use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    num::NonZeroU16,
};

use crate::error::{Error, Result};

#[cfg(test)]
#[path = "unit_tests/destination_tests.rs"]
mod tests;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DomainName(String);

impl DomainName {
    pub fn parse(input: &str) -> Result<Self> {
        let name = input.strip_suffix('.').unwrap_or(input);
        if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
            return Err(Error::Address("invalid domain name"));
        }
        // Reject numeric-only names, including legacy IPv4 textual representations.
        if name.split('.').all(|label| {
            !label.is_empty()
                && (label.bytes().all(|b| b.is_ascii_digit())
                    || label
                        .strip_prefix("0x")
                        .or_else(|| label.strip_prefix("0X"))
                        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())))
        }) {
            return Err(Error::Address("invalid domain name"));
        }
        for label in name.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(Error::Address("invalid domain name"));
            }
        }
        Ok(Self(name.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    Domain(DomainName),
    Ip(IpAddr),
}

impl Host {
    pub(crate) fn into_canonical(self) -> Self {
        match self {
            Self::Ip(ip) => Self::Ip(ip.to_canonical()),
            domain => domain,
        }
    }
}

pub(crate) trait SocketAddrExt {
    fn into_canonical(self) -> Self;
}

impl SocketAddrExt for SocketAddr {
    fn into_canonical(self) -> Self {
        match self {
            Self::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(ip) => Self::new(ip.into(), v6.port()),
                None => self,
            },
            Self::V4(_) => self,
        }
    }
}

/// A protocol endpoint whose port may be zero, unlike an outbound destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub host: Host,
    pub port: u16,
}

impl From<std::net::SocketAddr> for Endpoint {
    fn from(address: std::net::SocketAddr) -> Self {
        Self {
            host: Host::Ip(address.ip()),
            port: address.port(),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Destination {
    pub host: Host,
    pub port: NonZeroU16,
}

impl Destination {
    pub fn new(host: Host, port: u16) -> Result<Self> {
        Ok(Self {
            host,
            port: NonZeroU16::new(port).ok_or(Error::Address("invalid destination port"))?,
        })
    }

    /// Parse a textual host and port, not a typed SOCKS5 address.
    pub fn parse_endpoint(input: &str) -> Result<Self> {
        if let Ok(addr) = input.parse::<std::net::SocketAddr>() {
            if let std::net::SocketAddr::V6(v6) = addr
                && v6.scope_id() != 0
            {
                return Err(Error::Address("scoped IPv6 destination address"));
            }
            return Self::new(Host::Ip(addr.ip()), addr.port());
        }
        let (name, port) = input
            .rsplit_once(':')
            .ok_or(Error::Address("invalid destination endpoint"))?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Address("invalid destination port"));
        }
        Self::new(
            Host::Domain(DomainName::parse(name)?),
            port.parse().map_err(|_| Error::Address("invalid destination port"))?,
        )
    }
}
