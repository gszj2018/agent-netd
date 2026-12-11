//! Upstream SOCKS5 client state machine (RFC 1928 and RFC 1929).

use std::io::IoSlice;

use secrecy::ExposeSecret;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    config::secrets::UpstreamAuth,
    destination::{Destination, Endpoint},
    socks5::{
        address::{AddressError, read_address, write_addressed_message},
        reply::Reply,
    },
    tcp::{AsyncReadVectored, vectored::write_all_vectored},
};

use super::ConnectError;

#[cfg(test)]
#[path = "../unit_tests/outbound/upstream_tests.rs"]
mod tests;

pub(super) async fn connect(
    stream: &mut (impl AsyncReadVectored + AsyncWrite + Unpin),
    target: &Destination,
    auth: Option<&UpstreamAuth>,
) -> Result<Endpoint, ConnectError> {
    negotiate(stream, auth).await?;
    request_command(stream, 1, &target.host, target.port.get()).await
}

pub(super) async fn associate(
    stream: &mut (impl AsyncReadVectored + AsyncWrite + Unpin),
    source: &Endpoint,
    auth: Option<&UpstreamAuth>,
) -> Result<Endpoint, ConnectError> {
    negotiate(stream, auth).await?;
    request_command(stream, 3, &source.host, source.port).await
}

async fn request_command(
    stream: &mut (impl AsyncReadVectored + AsyncWrite + Unpin),
    command: u8,
    host: &crate::destination::Host,
    port: u16,
) -> Result<Endpoint, ConnectError> {
    write_addressed_message(stream, [5, command, 0], host, port).await?;
    stream.flush().await?;

    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        return Err(ConnectError::Protocol("invalid upstream response header"));
    }
    let reply = Reply::from_byte(header[1]).ok_or(ConnectError::Protocol("invalid upstream reply code"))?;
    let bound = read_address(stream, header[3]).await.map_err(|error| match error {
        AddressError::Io(error) => ConnectError::Io(error),
        AddressError::Invalid => ConnectError::Protocol("invalid upstream bound address"),
    })?;
    if reply != Reply::Succeeded {
        return Err(ConnectError::Rejected(reply));
    }
    Ok(bound)
}

async fn negotiate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: Option<&UpstreamAuth>,
) -> Result<(), ConnectError> {
    // Only offer the configured method; never downgrade authenticated connections.
    let method = if auth.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    stream.flush().await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    if response[0] != 5 {
        return Err(ConnectError::Protocol("invalid upstream method response"));
    }
    if response[1] != method {
        return Err(ConnectError::Protocol(
            "configured upstream authentication method not accepted",
        ));
    }
    if let Some(auth) = auth {
        let username = auth.username.as_bytes();
        let password = auth.password.expose_secret().as_bytes();
        // Configuration loading guarantees both credential lengths are in 1..=255.
        write_all_vectored(
            stream,
            &mut [
                IoSlice::new(&[1, username.len() as u8]),
                IoSlice::new(username),
                IoSlice::new(&[password.len() as u8]),
                IoSlice::new(password),
            ],
        )
        .await?;
        stream.flush().await?;
        stream.read_exact(&mut response).await?;
        if response[0] != 1 {
            return Err(ConnectError::Protocol("invalid upstream authentication response"));
        }
        if response[1] != 0 {
            return Err(ConnectError::Protocol("upstream authentication failed"));
        }
    }
    Ok(())
}
