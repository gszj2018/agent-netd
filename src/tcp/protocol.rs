//! Bounded protocol fields. Complete operations can make partial progress before cancellation.

use std::{
    future::Future,
    io::{self, ErrorKind, IoSlice},
};

#[cfg(test)]
#[path = "../unit_tests/tcp/protocol_tests.rs"]
mod tests;

// Three-byte command header, ATYP, domain length, domain and port. Larger messages
// (notably username/password authentication) are sent as borrowed segments.
pub(super) const MAX_FIELD: usize = 3 + 1 + 1 + 255 + 2;

pub(super) fn check_length(length: usize) -> io::Result<()> {
    if length > MAX_FIELD {
        return Err(io::Error::new(ErrorKind::InvalidInput, "protocol field too large"));
    }
    Ok(())
}

pub trait ProtocolRead: Send {
    /// Decode at most `limit` bytes. An empty slice indicates EOF or a zero limit.
    /// Pending must not consume input. Field lengths are bounded by the largest SOCKS5 command.
    fn receive<T: Send>(
        &mut self,
        limit: usize,
        decode: impl FnOnce(&[u8]) -> T + Send,
    ) -> impl Future<Output = io::Result<T>> + Send;

    /// Decode once, only after the entire field arrives. Never request bytes beyond the field.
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

pub trait ProtocolWrite: Send {
    /// Encode exactly `length` bytes once, returning the initialized byte count.
    /// A failed or incomplete encoding must not publish any part of the field.
    fn send_encoded(
        &mut self,
        length: usize,
        encode: impl FnOnce(&mut [u8]) -> io::Result<usize> + Send,
    ) -> impl Future<Output = io::Result<()>> + Send {
        send_buffered(self, length, encode)
    }

    /// Advance the borrowed descriptors until all bytes have been accepted. Does not flush.
    fn send_segments(&mut self, segments: &mut [IoSlice<'_>]) -> impl Future<Output = io::Result<()>> + Send;
    fn flush_protocol(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    fn shutdown_protocol(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

pub(super) fn encode_field(bytes: &mut [u8], encode: impl FnOnce(&mut [u8]) -> io::Result<usize>) -> io::Result<()> {
    if encode(bytes)? != bytes.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "incorrect protocol field length",
        ));
    }
    Ok(())
}

async fn send_buffered(
    writer: &mut (impl ProtocolWrite + ?Sized),
    length: usize,
    encode: impl FnOnce(&mut [u8]) -> io::Result<usize>,
) -> io::Result<()> {
    check_length(length)?;
    let mut field = [0; MAX_FIELD];
    let bytes = &mut field[..length];
    encode_field(bytes, encode)?;
    writer.send_segments(&mut [IoSlice::new(bytes)]).await
}

pub(super) struct Segments<'s, 'a>(pub(super) &'s mut [IoSlice<'a>]);

impl Segments<'_, '_> {
    pub(super) fn remaining(&self) -> Option<&[IoSlice<'_>]> {
        let first = self.0.iter().position(|buf| !buf.is_empty())?;
        Some(&self.0[first..])
    }

    pub(super) fn advance(&mut self, count: usize) -> io::Result<()> {
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut self.0, count);
        Ok(())
    }
}
