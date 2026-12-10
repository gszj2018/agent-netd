//! Downstream SOCKS5 framing. Never read beyond the current protocol message.

use std::{io, net::Ipv4Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::destination::{Endpoint, Host};

use super::{
    Command,
    address::{AddressError, MAX_ADDRESS_LEN, encode_address, read_address},
    reply::Reply,
};

#[cfg(test)]
#[path = "../unit_tests/socks5/protocol_tests.rs"]
mod tests;

pub(super) struct Request {
    pub command: Command,
    pub host: Host,
    pub port: u16,
}

#[derive(Debug)]
pub(super) enum HandshakeError {
    Io(io::Error),
    InvalidMessage,
    NoAcceptableMethod,
}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) async fn handshake(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<Request, HandshakeError> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(HandshakeError::InvalidMessage);
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    stream.read_exact(methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff]).await?;
        stream.flush().await?;
        return Err(HandshakeError::NoAcceptableMethod);
    }
    stream.write_all(&[5, 0]).await?;
    stream.flush().await?;

    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        send_reply(stream, Reply::GeneralFailure, None).await?;
        return Err(HandshakeError::InvalidMessage);
    }
    let command = match header[1] {
        1 => Command::Connect,
        2 => Command::Bind,
        3 => Command::UdpAssociate,
        _ => Command::Unknown,
    };
    let Endpoint { host, port } = match read_address(stream, header[3]).await {
        Ok(address) => address,
        Err(AddressError::Io(error)) => return Err(HandshakeError::Io(error)),
        Err(AddressError::Invalid) => {
            send_reply(stream, Reply::AddressNotSupported, None).await?;
            return Err(HandshakeError::InvalidMessage);
        }
    };
    Ok(Request {
        command,
        host: host.into_canonical(),
        port,
    })
}

pub(super) async fn send_reply(
    stream: &mut (impl AsyncWrite + Unpin),
    reply: Reply,
    bound: Option<&Endpoint>,
) -> io::Result<()> {
    let unspecified = Endpoint {
        host: Host::Ip(Ipv4Addr::UNSPECIFIED.into()),
        port: 0,
    };
    let bound = bound.unwrap_or(&unspecified);
    let mut bytes = [0; 3 + MAX_ADDRESS_LEN];
    bytes[0] = 5;
    bytes[1] = reply as u8;
    let length = encode_address(&bound.host, bound.port, &mut bytes[3..]);
    stream.write_all(&bytes[..3 + length]).await?;
    stream.flush().await
}
