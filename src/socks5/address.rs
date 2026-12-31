//! Shared SOCKS5 address framing for the downstream and upstream roles.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::{
    destination::{DomainName, Endpoint, Host},
    tcp::{ContiguousEncoder, ProtocolEncoder, ProtocolRead, ProtocolWrite},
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

pub(super) fn address_len(host: &Host) -> usize {
    let length = match host {
        Host::Ip(IpAddr::V4(_)) => 4,
        Host::Ip(IpAddr::V6(_)) => 16,
        Host::Domain(domain) => 1 + domain.as_str().len(),
    };
    1 + length + 2
}

pub(super) fn put_address<'a>(out: &mut impl ProtocolEncoder<'a>, host: &'a Host, port: u16) {
    match host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.put_u8(1);
            out.put_array(ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.put_u8(4);
            out.put_array(ip.octets());
        }
        Host::Domain(domain) => {
            let name = domain.as_str().as_bytes();
            out.put_u8(3);
            out.put_u8(name.len() as u8);
            out.put_slice(name);
        }
    }
    out.put_u16(port);
}

/// Write a complete SOCKS5 request or reply.
pub(crate) fn write_addressed_message<'a>(
    stream: &'a mut impl ProtocolWrite,
    header: [u8; 3],
    host: &'a Host,
    port: u16,
) -> impl Future<Output = io::Result<()>> + Send {
    stream.send_encoded(header.len() + address_len(host), move |out| {
        out.put_array(header);
        put_address(out, host, port);
    })
}

/// Encode ATYP, address and port into a buffer of at least MAX_ADDRESS_LEN bytes.
pub(crate) fn encode_address(host: &Host, port: u16, bytes: &mut [u8]) -> usize {
    let length = address_len(host);
    ContiguousEncoder::encode(&mut bytes[..length], |out| put_address(out, host, port));
    length
}
