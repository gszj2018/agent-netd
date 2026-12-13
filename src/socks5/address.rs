//! Shared SOCKS5 address framing for the downstream and upstream roles.

use std::{
    io::{self, IoSlice},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
    destination::{DomainName, Endpoint, Host},
    tcp::{ProtocolRead, ProtocolWrite},
};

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

pub(crate) async fn read_address(stream: &mut impl ProtocolRead, atyp: u8) -> Result<Endpoint, AddressError> {
    let length = match atyp {
        1 => 4,
        4 => 16,
        3 => usize::from(stream.receive_byte().await?),
        _ => return Err(AddressError::Invalid),
    };
    stream
        .receive_exact(length + 2, |bytes| decode_endpoint(atyp, length, bytes))
        .await?
        .ok_or(AddressError::Invalid)
}

fn decode_endpoint(atyp: u8, length: usize, bytes: &[u8]) -> Option<Endpoint> {
    let (address, port) = bytes.split_at(length);
    Some(Endpoint {
        host: decode_host(atyp, address)?,
        port: u16::from_be_bytes(port.try_into().ok()?),
    })
}

fn decode_host(atyp: u8, bytes: &[u8]) -> Option<Host> {
    Some(match atyp {
        1 => Host::Ip(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        4 => Host::Ip(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
        3 => {
            // Some peers use the domain field for IP literals as well as names.
            let text = std::str::from_utf8(bytes).ok()?;
            match text.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(DomainName::parse(text).ok()?),
            }
        }
        _ => return None,
    })
}

/// Decode one complete address, leaving any subsequent payload untouched.
pub(crate) fn decode_address(bytes: &[u8]) -> Option<(Endpoint, usize)> {
    let atyp = *bytes.first()?;
    let (start, length) = match atyp {
        1 => (1, 4),
        4 => (1, 16),
        3 => (2, usize::from(*bytes.get(1)?)),
        _ => return None,
    };
    let end = start + length;
    Some((decode_endpoint(atyp, length, bytes.get(start..end + 2)?)?, end + 2))
}

enum EncodedHost<'a> {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain { header: [u8; 2], name: &'a [u8] },
}

impl<'a> EncodedHost<'a> {
    fn new(host: &'a Host) -> Self {
        match host {
            Host::Ip(IpAddr::V4(ip)) => Self::V4(ip.octets()),
            Host::Ip(IpAddr::V6(ip)) => Self::V6(ip.octets()),
            Host::Domain(domain) => {
                let name = domain.as_str().as_bytes();
                Self::Domain {
                    header: [3, name.len() as u8],
                    name,
                }
            }
        }
    }

    fn parts(&self) -> [&[u8]; 2] {
        match self {
            Self::V4(bytes) => [&[1], bytes],
            Self::V6(bytes) => [&[4], bytes],
            Self::Domain { header, name } => [header, name],
        }
    }
}

/// Write a complete SOCKS5 request or reply without assembling a contiguous packet.
pub(crate) async fn write_addressed_message(
    stream: &mut impl ProtocolWrite,
    header: [u8; 3],
    host: &Host,
    port: u16,
) -> io::Result<()> {
    let encoded = EncodedHost::new(host);
    let [address_header, address] = encoded.parts();
    let port = port.to_be_bytes();
    stream
        .send_segments(&mut [
            IoSlice::new(&header),
            IoSlice::new(address_header),
            IoSlice::new(address),
            IoSlice::new(&port),
        ])
        .await
}

/// Encode ATYP, address and port into a buffer of at least MAX_ADDRESS_LEN bytes.
pub(crate) fn encode_address(host: &Host, port: u16, bytes: &mut [u8]) -> usize {
    let encoded = EncodedHost::new(host);
    let [header, address] = encoded.parts();
    let mut end = 0;
    for part in [header, address, &port.to_be_bytes()] {
        bytes[end..end + part.len()].copy_from_slice(part);
        end += part.len();
    }
    end
}
