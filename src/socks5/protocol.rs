//! Downstream SOCKS5 framing. Never read beyond the current protocol message.

use std::{io, net::Ipv4Addr};

use crate::{
    destination::{Endpoint, Host},
    tcp::{ProtocolRead, ProtocolWrite},
};

use super::{
    Command,
    address::{AddressError, read_address, write_addressed_message},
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

pub(super) async fn handshake(stream: &mut (impl ProtocolRead + ProtocolWrite)) -> Result<Request, HandshakeError> {
    let (version, count) = stream.receive_exact(2, |bytes| (bytes[0], bytes[1])).await?;
    if version != 5 {
        return Err(HandshakeError::InvalidMessage);
    }
    let accepted = stream
        .receive_exact(usize::from(count), |methods| methods.contains(&0))
        .await?;
    stream
        .send_encoded(2, |bytes| {
            bytes[0] = 5;
            bytes[1] = if accepted { 0 } else { 0xff };
            Ok(2)
        })
        .await?;
    stream.flush_protocol().await?;
    if !accepted {
        return Err(HandshakeError::NoAcceptableMethod);
    }

    let (valid, command, atyp) = stream
        .receive_exact(4, |bytes| (bytes[0] == 5 && bytes[2] == 0, bytes[1], bytes[3]))
        .await?;
    if !valid {
        send_reply(stream, Reply::GeneralFailure, None).await?;
        return Err(HandshakeError::InvalidMessage);
    }
    let command = match command {
        1 => Command::Connect,
        2 => Command::Bind,
        3 => Command::UdpAssociate,
        _ => Command::Unknown,
    };
    let Endpoint { host, port } = match read_address(stream, atyp).await {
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
    stream: &mut impl ProtocolWrite,
    reply: Reply,
    bound: Option<&Endpoint>,
) -> io::Result<()> {
    let unspecified = Endpoint {
        host: Host::Ip(Ipv4Addr::UNSPECIFIED.into()),
        port: 0,
    };
    let bound = bound.unwrap_or(&unspecified);
    write_addressed_message(stream, [5, reply as u8, 0], &bound.host, bound.port).await?;
    stream.flush_protocol().await
}
