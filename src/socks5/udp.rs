//! SOCKS5 UDP framing (unfragmented, ordinary UDP datagrams only).

use std::net::SocketAddr;

use crate::destination::Destination;

use super::address::{MAX_ADDRESS_LEN, decode_address, encode_address};

#[cfg(test)]
#[path = "../unit_tests/socks5/udp_tests.rs"]
mod tests;

// A receive buffer large enough for an entire non-jumbo datagram, regardless of address family.
pub(crate) const RECEIVE_CAPACITY: usize = 65535;

pub(crate) fn max_payload(endpoint: SocketAddr) -> usize {
    if endpoint.is_ipv4() { 65507 } else { 65527 }
}

pub(crate) fn decode(packet: &[u8]) -> Option<(Destination, &[u8])> {
    if packet.len() > 65527 || packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let (endpoint, length) = decode_address(&packet[3..])?;
    let destination = Destination::new(endpoint.host, endpoint.port).ok()?;
    Some((destination, &packet[3 + length..]))
}

pub(crate) fn encode(target: &Destination, payload: &[u8], capacity: usize) -> Option<Vec<u8>> {
    let mut header = [0; 3 + MAX_ADDRESS_LEN];
    let length = 3 + encode_address(&target.host, target.port.get(), &mut header[3..]);
    if payload.len() > capacity.saturating_sub(length) || length > capacity {
        return None;
    }
    let mut packet = Vec::with_capacity(length + payload.len());
    packet.extend_from_slice(&header[..length]);
    packet.extend_from_slice(payload);
    Some(packet)
}
