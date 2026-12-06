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
    let host = match atyp {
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
            // Consume the port even for an invalid name before reporting an invalid address.
            let port = stream.read_u16().await?;
            let domain = std::str::from_utf8(&address[..length])
                .ok()
                .and_then(|name| DomainName::parse(name).ok())
                .ok_or(AddressError::Invalid)?;
            return Ok(Endpoint {
                host: Host::Domain(domain),
                port,
            });
        }
        _ => return Err(AddressError::Invalid),
    };
    let port = stream.read_u16().await?;
    Ok(Endpoint { host, port })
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
