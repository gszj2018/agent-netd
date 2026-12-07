//! Shared SOCKS5 address framing for the downstream and upstream roles.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::destination::{DomainName, Endpoint, Host};

pub(crate) const MAX_ADDRESS_LEN: usize = 259;

pub(crate) enum AddressError {
    Io(io::Error),
    Invalid,
}

impl From<io::Error> for AddressError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) async fn read_address(stream: &mut (impl AsyncRead + Unpin), atyp: u8) -> Result<Endpoint, AddressError> {
    let mut bytes = [0; MAX_ADDRESS_LEN];
    bytes[0] = atyp;
    let (start, end) = match atyp {
        1 => (1, 7),
        4 => (1, 19),
        3 => {
            bytes[1] = stream.read_u8().await?;
            (2, 4 + usize::from(bytes[1]))
        }
        _ => return Err(AddressError::Invalid),
    };
    stream.read_exact(&mut bytes[start..end]).await?;
    decode_address(&bytes[..end])
        .map(|(endpoint, _)| endpoint)
        .ok_or(AddressError::Invalid)
}

/// Decode one complete address, leaving any subsequent payload untouched.
pub(crate) fn decode_address(bytes: &[u8]) -> Option<(Endpoint, usize)> {
    let (host, end) = match *bytes.first()? {
        1 => (
            Host::Ip(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(1..5)?).ok()?).into()),
            5,
        ),
        4 => (
            Host::Ip(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(1..17)?).ok()?).into()),
            17,
        ),
        3 => {
            let end = 2 + usize::from(*bytes.get(1)?);
            let name = std::str::from_utf8(bytes.get(2..end)?).ok()?;
            (Host::Domain(DomainName::parse(name).ok()?), end)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(bytes.get(end..end + 2)?.try_into().ok()?);
    Some((Endpoint { host, port }, end + 2))
}

/// Encode ATYP, address and port into a buffer of at least MAX_ADDRESS_LEN bytes.
pub(crate) fn encode_address(host: &Host, port: u16, bytes: &mut [u8]) -> usize {
    let end = match host {
        Host::Ip(IpAddr::V4(ip)) => {
            bytes[0] = 1;
            bytes[1..5].copy_from_slice(&ip.octets());
            5
        }
        Host::Ip(IpAddr::V6(ip)) => {
            bytes[0] = 4;
            bytes[1..17].copy_from_slice(&ip.octets());
            17
        }
        Host::Domain(domain) => {
            let name = domain.as_str().as_bytes();
            bytes[0] = 3;
            bytes[1] = name.len() as u8;
            bytes[2..2 + name.len()].copy_from_slice(name);
            2 + name.len()
        }
    };
    bytes[end..end + 2].copy_from_slice(&port.to_be_bytes());
    end + 2
}
