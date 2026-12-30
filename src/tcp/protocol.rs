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

/// Append-only encoder for one control message. Fixed fields occupy at most 22 bytes;
/// up to two nonempty slices (such as username and password) may be borrowed.
pub struct ProtocolEncoder<'buf, 'data> {
    bytes: &'buf mut [u8],
    // Without an insertion table, all fields go directly into the destination.
    insertions: Option<&'buf mut [(usize, &'data [u8]); MAX_BORROWED]>,
    fixed: usize,
    borrowed: usize,
    written: usize,
}

impl<'buf, 'data> ProtocolEncoder<'buf, 'data> {
    pub(crate) fn contiguous(bytes: &'buf mut [u8], encode: impl FnOnce(&mut Self)) {
        Self::encode(bytes.len(), bytes, None, encode);
    }

    pub(super) fn encode(
        length: usize,
        bytes: &'buf mut [u8],
        insertions: Option<&'buf mut [(usize, &'data [u8]); MAX_BORROWED]>,
        encode: impl FnOnce(&mut Self),
    ) -> (usize, usize) {
        let mut out = Self {
            bytes,
            insertions,
            fixed: 0,
            borrowed: 0,
            written: 0,
        };
        encode(&mut out);
        assert_eq!(out.written, length, "incorrect protocol message length");
        (out.fixed, out.borrowed)
    }

    pub fn put_u8(&mut self, value: u8) {
        self.put_array([value]);
    }

    pub fn put_u16(&mut self, value: u16) {
        self.put_array(value.to_be_bytes());
    }

    pub fn put_array<const N: usize>(&mut self, value: [u8; N]) {
        assert!(N <= MAX_INLINE - self.fixed);
        let start = if self.insertions.is_some() {
            self.fixed
        } else {
            self.written
        };
        self.bytes[start..start + N].copy_from_slice(&value);
        self.fixed += N;
        self.written += N;
    }

    pub fn put_slice(&mut self, value: &'data [u8]) {
        if value.is_empty() {
            return;
        }
        assert!(self.borrowed < MAX_BORROWED);
        let end = self.written + value.len();
        assert!(end <= MAX_MESSAGE);
        if let Some(insertions) = &mut self.insertions {
            insertions[self.borrowed] = (self.fixed, value);
        } else {
            self.bytes[self.written..end].copy_from_slice(value);
        }
        self.borrowed += 1;
        self.written = end;
    }
}

/// Accepted bytes progress without another call. Success does not imply completion or delivery.
/// Cancellation does not roll back an accepted prefix.
pub trait ProtocolWrite: Send {
    /// Encode exactly `length` bytes once, then accept the entire message. Zero skips encoding;
    /// lengths above 513 are rejected before encoding. The destination never escapes the callback.
    fn send_encoded<'data>(
        &'data mut self,
        length: usize,
        encode: impl FnOnce(&mut ProtocolEncoder<'_, 'data>) + Send,
    ) -> impl Future<Output = io::Result<()>> + Send;
}
