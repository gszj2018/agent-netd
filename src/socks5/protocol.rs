//! Downstream SOCKS5 framing. Never read beyond the current protocol message.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::destination::{DomainName, Host};

use super::Command;

#[cfg(test)]
#[path = "../unit_tests/socks5/protocol_tests.rs"]
mod tests;

pub(super) struct Request {
    pub command: Command,
    pub host: Host,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressNotSupported = 8,
}

impl Reply {
    pub(super) fn from_io(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => Self::HostUnreachable,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            _ => Self::GeneralFailure,
        }
    }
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
        return Err(HandshakeError::NoAcceptableMethod);
    }
    stream.write_all(&[5, 0]).await?;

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
    let host = match header[3] {
        1 => {
            let mut address = [0; 4];
            stream.read_exact(&mut address).await?;
            Host::Ip(Ipv4Addr::from(address).into())
        }
        4 => {
            let mut address = [0; 16];
            stream.read_exact(&mut address).await?;
            Host::Ip(Ipv6Addr::from(address).into())
        }
        3 => {
            let length = usize::from(stream.read_u8().await?);
            let mut address = [0; 255];
            stream.read_exact(&mut address[..length]).await?;
            // Consume the port even if the domain is invalid, so a complete request can receive a reply.
            let port = stream.read_u16().await?;
            let domain = std::str::from_utf8(&address[..length])
                .ok()
                .and_then(|name| DomainName::parse(name).ok());
            let Some(domain) = domain else {
                send_reply(stream, Reply::AddressNotSupported, None).await?;
                return Err(HandshakeError::InvalidMessage);
            };
            return Ok(Request {
                command,
                host: Host::Domain(domain),
                port,
            });
        }
        _ => {
            send_reply(stream, Reply::AddressNotSupported, None).await?;
            return Err(HandshakeError::InvalidMessage);
        }
    };
    let port = stream.read_u16().await?;
    Ok(Request { command, host, port })
}

pub(super) async fn send_reply(
    stream: &mut (impl AsyncWrite + Unpin),
    reply: Reply,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut bytes = [0; 22];
    bytes[0] = 5;
    bytes[1] = reply as u8;
    let end = match bound.ip() {
        IpAddr::V4(ip) => {
            bytes[3] = 1;
            bytes[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            bytes[3] = 4;
            bytes[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    bytes[end..end + 2].copy_from_slice(&bound.port().to_be_bytes());
    stream.write_all(&bytes[..end + 2]).await
}
