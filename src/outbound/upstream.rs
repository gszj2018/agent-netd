//! Upstream SOCKS5 client state machine (RFC 1928 and RFC 1929).

use std::io::IoSlice;

use secrecy::ExposeSecret;

use crate::{
    config::secrets::UpstreamAuth,
    destination::{Destination, Endpoint},
    socks5::{
        address::{AddressError, read_address, write_addressed_message},
        reply::Reply,
    },
    tcp::{ProtocolRead, ProtocolWrite},
};

use super::ConnectError;

#[cfg(test)]
#[path = "../unit_tests/outbound/upstream_tests.rs"]
mod tests;

pub(super) async fn connect(
    stream: &mut (impl ProtocolRead + ProtocolWrite),
    target: &Destination,
    auth: Option<&UpstreamAuth>,
) -> Result<Endpoint, ConnectError> {
    negotiate(stream, auth).await?;
    request_command(stream, 1, &target.host, target.port.get()).await
}

pub(super) async fn associate(
    stream: &mut (impl ProtocolRead + ProtocolWrite),
    source: &Endpoint,
    auth: Option<&UpstreamAuth>,
) -> Result<Endpoint, ConnectError> {
    negotiate(stream, auth).await?;
    request_command(stream, 3, &source.host, source.port).await
}

async fn request_command(
    stream: &mut (impl ProtocolRead + ProtocolWrite),
    command: u8,
    host: &crate::destination::Host,
    port: u16,
) -> Result<Endpoint, ConnectError> {
    write_addressed_message(stream, [5, command, 0], host, port).await?;
    stream.flush_protocol().await?;

    let (valid, code, atyp) = stream
        .receive_exact(4, |bytes| (bytes[0] == 5 && bytes[2] == 0, bytes[1], bytes[3]))
        .await?;
    if !valid {
        return Err(ConnectError::Protocol("invalid upstream response header"));
    }
    let reply = Reply::from_byte(code).ok_or(ConnectError::Protocol("invalid upstream reply code"))?;
    let bound = read_address(stream, atyp).await.map_err(|error| match error {
        AddressError::Io(error) => ConnectError::Io(error),
        AddressError::Invalid => ConnectError::Protocol("invalid upstream bound address"),
    })?;
    if reply != Reply::Succeeded {
        return Err(ConnectError::Rejected(reply));
    }
    Ok(bound)
}

async fn negotiate(
    stream: &mut (impl ProtocolRead + ProtocolWrite),
    auth: Option<&UpstreamAuth>,
) -> Result<(), ConnectError> {
    // Only offer the configured method; never downgrade authenticated connections.
    let method = if auth.is_some() { 2 } else { 0 };
    stream
        .send_encoded(3, |bytes| {
            bytes[0] = 5;
            bytes[1] = 1;
            bytes[2] = method;
            Ok(3)
        })
        .await?;
    stream.flush_protocol().await?;
    let (version, selected) = stream.receive_exact(2, |bytes| (bytes[0], bytes[1])).await?;
    if version != 5 {
        return Err(ConnectError::Protocol("invalid upstream method response"));
    }
    if selected != method {
        return Err(ConnectError::Protocol(
            "configured upstream authentication method not accepted",
        ));
    }
    if let Some(auth) = auth {
        let username = auth.username.as_bytes();
        let password = auth.password.expose_secret().as_bytes();
        // Configuration loading guarantees both credential lengths are in 1..=255.
        stream
            .send_segments(&mut [
                IoSlice::new(&[1, username.len() as u8]),
                IoSlice::new(username),
                IoSlice::new(&[password.len() as u8]),
                IoSlice::new(password),
            ])
            .await?;
        stream.flush_protocol().await?;
        let (version, status) = stream.receive_exact(2, |bytes| (bytes[0], bytes[1])).await?;
        if version != 1 {
            return Err(ConnectError::Protocol("invalid upstream authentication response"));
        }
        if status != 0 {
            return Err(ConnectError::Protocol("upstream authentication failed"));
        }
    }
    Ok(())
}
