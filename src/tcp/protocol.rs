//! Bounded protocol fields. Complete operations can make partial progress before cancellation.

use std::{
    future::Future,
    io::{self, ErrorKind},
};

#[cfg(test)]
#[path = "../unit_tests/tcp/protocol_tests.rs"]
mod tests;

// Largest SOCKS5 command, RFC 1929 authentication, and IPv6 command respectively.
pub(super) const MAX_FIELD: usize = 3 + 1 + 1 + 255 + 2;
pub(super) const MAX_MESSAGE: usize = 3 + 255 + 255;
pub(super) const MAX_INLINE: usize = 3 + 1 + 16 + 2;
pub(super) const MAX_BORROWED: usize = 2;

pub(super) fn check_length(length: usize) -> io::Result<()> {
    if length > MAX_FIELD {
        return Err(io::Error::new(ErrorKind::InvalidInput, "protocol field too large"));
    }
    Ok(())
}

pub trait ProtocolRead: Send {
    /// Decode once, only after the entire field arrives. Never request bytes beyond the field.
    /// Lengths are bounded by the largest SOCKS5 command. Early EOF returns `UnexpectedEof`.
    fn receive_exact<T: Send>(
        &mut self,
        length: usize,
        decode: impl FnOnce(&[u8]) -> T + Send,
    ) -> impl Future<Output = io::Result<T>> + Send;

    /// Cancellation-safe even when the same wait is repeatedly lost in `select!`.
    fn receive_byte(&mut self) -> impl Future<Output = io::Result<u8>> + Send {
        self.receive_exact(1, |bytes| bytes[0])
    }
}

pub(super) fn check_message_length(length: usize) -> io::Result<()> {
    if length > MAX_MESSAGE {
        return Err(io::Error::new(ErrorKind::InvalidInput, "protocol message too large"));
    }
    Ok(())
}

/// Append protocol fields in wire order. Only `put_slice` may borrow data after the call.
pub trait ProtocolEncoder<'data> {
    fn put_u8(&mut self, value: u8) {
        self.put_array([value]);
    }

    fn put_u16(&mut self, value: u16) {
        self.put_array(value.to_be_bytes());
    }

    fn put_array<const N: usize>(&mut self, value: [u8; N]);
    fn put_slice(&mut self, value: &'data [u8]);
}

impl ProtocolEncoder<'_> for Vec<u8> {
    fn put_u8(&mut self, value: u8) {
        self.push(value);
    }

    fn put_array<const N: usize>(&mut self, value: [u8; N]) {
        self.extend_from_slice(&value);
    }

    fn put_slice(&mut self, value: &[u8]) {
        self.extend_from_slice(value);
    }
}

pub struct ContiguousEncoder<'buf> {
    remaining: &'buf mut [u8],
    fixed: usize,
    borrowed: usize,
}

impl<'buf> ContiguousEncoder<'buf> {
    pub(crate) fn encode(bytes: &'buf mut [u8], encode: impl FnOnce(&mut Self)) {
        let mut out = Self {
            remaining: bytes,
            fixed: 0,
            borrowed: 0,
        };
        encode(&mut out);
        assert!(out.remaining.is_empty(), "incorrect protocol message length");
    }

    fn append(&mut self, value: &[u8]) {
        let field = self
            .remaining
            .split_off_mut(..value.len())
            .expect("protocol message too long");
        field.copy_from_slice(value);
    }
}

impl ProtocolEncoder<'_> for ContiguousEncoder<'_> {
    fn put_array<const N: usize>(&mut self, value: [u8; N]) {
        assert!(N <= MAX_INLINE - self.fixed);
        self.append(&value);
        self.fixed += N;
    }

    fn put_slice(&mut self, value: &[u8]) {
        if !value.is_empty() {
            assert!(self.borrowed < MAX_BORROWED);
            self.append(value);
            self.borrowed += 1;
        }
    }
}

/// Accepted bytes progress without another call. Success does not imply completion or delivery.
/// Cancellation does not roll back an accepted prefix.
pub trait ProtocolWrite: Send {
    /// Control messages have at most 22 fixed bytes and two nonempty borrowed slices.
    type Encoder<'buf, 'data>: ProtocolEncoder<'data>;

    /// Encode exactly `length` bytes once, then accept the entire message. Zero skips encoding;
    /// lengths above 513 are rejected before encoding. The destination never escapes the callback.
    fn send_encoded<'data>(
        &'data mut self,
        length: usize,
        encode: impl for<'buf> FnOnce(&mut Self::Encoder<'buf, 'data>) + Send,
    ) -> impl Future<Output = io::Result<()>> + Send;
}
