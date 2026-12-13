//! Completion-based ciphertext buffers. Neither loan may escape its callback.

use std::{
    io,
    ops::Range,
    task::{Context, Poll, ready},
};

use super::{TlsTransport, invalid};

// rustls 0.23.48: DeframerVecBuffer::prepare_read caps a joining handshake at 0xffff
// wire bytes. This also covers MAX_WIRE_SIZE (16384 + 2048 + 5) for individual records.
const INPUT_LIMIT: usize = 0xffff;
// Budget two rustls DEFAULT_BUFFER_LIMITs for a control flight and a previous
// fragmented write. This is a local backstop, not a TLS wire-format limit.
const OUTPUT_LIMIT: usize = 2 * 64 * 1024;

// Keep geometric growth for one-byte receives without requesting spare capacity
// beyond the window limit. Only the logical length is ever passed to rustls.
fn reserve(bytes: &mut Vec<u8>, additional: usize, limit: usize) -> io::Result<()> {
    let end = bytes
        .len()
        .checked_add(additional)
        .filter(|&n| n <= limit)
        .ok_or_else(invalid)?;
    if end > bytes.capacity() {
        bytes.reserve_exact(end.next_power_of_two().min(limit) - bytes.len());
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct Input {
    valid: Range<usize>,
    offered: usize,
    saved: Vec<u8>,
    pending: Option<Range<usize>>,
}

impl Input {
    pub(super) fn waiting(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn offer_all(&mut self) {
        self.offered = self.valid.len();
    }

    pub(super) fn access<R>(
        &mut self,
        io: &mut impl TlsTransport,
        process: impl FnOnce(&mut [u8]) -> io::Result<R>,
    ) -> io::Result<R> {
        if self.offered == 0 {
            return process(&mut []);
        }
        let range = self.valid.start..self.valid.start + self.offered;
        if !self.saved.is_empty() {
            return process(&mut self.saved[range]);
        }
        debug_assert!(!self.waiting());
        io.received(|bytes| process(&mut bytes[range]))?
    }

    pub(super) fn discard(&mut self, count: usize, application_record: bool) -> io::Result<()> {
        self.offered = self.offered.checked_sub(count).ok_or_else(invalid)?;
        self.valid.start += count;
        if application_record {
            // ReadTraffic stops at the application record. Do not decrypt the next
            // record just to obtain WriteTraffic for a concurrent writer.
            self.offered = 0;
        }
        if self.valid.is_empty() && !self.waiting() {
            self.valid = 0..0;
            self.saved.clear();
        }
        Ok(())
    }

    fn prepare(&mut self, io: &mut impl TlsTransport, duplex: bool) -> io::Result<Range<usize>> {
        let capacity = io.capacity().min(INPUT_LIMIT);
        let used = self.valid.len();
        if capacity == 0 || used >= INPUT_LIMIT {
            return Err(invalid());
        }
        // During the handshake only the reader drives rustls while awaiting input.
        // Once duplex, a writer may need the exact, possibly modified, deframer
        // prefix while the whole receive allocation is inaccessible to the CPU.
        if self.saved.is_empty() && used != 0 && (duplex || used == capacity) {
            reserve(&mut self.saved, used, INPUT_LIMIT)?;
            io.received(|bytes| self.saved.extend_from_slice(&bytes[self.valid.clone()]))?;
            self.valid = 0..used;
        }
        if !self.saved.is_empty() {
            if self.valid.start != 0 {
                self.saved.copy_within(self.valid.clone(), 0);
                self.saved.truncate(used);
                self.valid = 0..used;
            }
            // Reserve space for the saved prefix whenever it fits. Restore only
            // that prefix on completion, not a copy of the entire new receive.
            if used < capacity {
                return Ok(used..capacity);
            }
            return Ok(0..capacity.min(INPUT_LIMIT - used));
        }
        if self.valid.end == capacity && self.valid.start != 0 {
            io.received(|bytes| bytes.copy_within(self.valid.clone(), 0))?;
            self.valid = 0..used;
        }
        Ok(self.valid.end..capacity)
    }

    pub(super) fn poll_more(
        &mut self,
        io: &mut impl TlsTransport,
        cx: &mut Context<'_>,
        duplex: bool,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_none() {
            self.pending = Some(self.prepare(io, duplex)?);
        }
        let range = self.pending.as_ref().unwrap().clone();
        let count = ready!(io.poll_receive(cx, range.clone()))?;
        self.pending = None;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        if count > range.len() {
            return Poll::Ready(Err(invalid()));
        }
        if !self.saved.is_empty() {
            if range.start == 0 {
                reserve(&mut self.saved, count, INPUT_LIMIT)?;
                io.received(|bytes| self.saved.extend_from_slice(&bytes[..count]))?;
            } else {
                io.received(|bytes| bytes[self.valid.clone()].copy_from_slice(&self.saved[self.valid.clone()]))?;
                self.saved.clear();
            }
        }
        self.valid.end += count;
        self.offer_all();
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
pub(super) struct Output {
    staged: usize,
    spill: Vec<u8>,
    offset: usize,
    sending: bool,
}

impl Output {
    // On InsufficientSize both rustls encoders retain the operation and report
    // the exact size needed. Retry that same state once, never a new record.
    pub(super) fn append(
        &mut self,
        io: &mut impl TlsTransport,
        mut encode: impl FnMut(&mut [u8]) -> io::Result<Result<usize, usize>>,
    ) -> io::Result<()> {
        let available = if self.sending || !self.spill.is_empty() {
            0
        } else {
            io.capacity() - self.staged
        };
        let result = if available == 0 {
            encode(&mut [])?
        } else {
            io.outgoing(|bytes| encode(&mut bytes[self.staged..]))??
        };
        match result {
            Ok(n) if n != 0 && n <= available => self.staged += n,
            Err(required) if required > available => {
                let start = self.spill.len();
                reserve(&mut self.spill, required, OUTPUT_LIMIT)?;
                self.spill.resize(start + required, 0);
                if encode(&mut self.spill[start..])? != Ok(required) {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    pub(super) fn submit(&mut self, io: &mut impl TlsTransport) -> io::Result<()> {
        debug_assert!(!self.sending);
        if self.staged == 0 && self.offset < self.spill.len() {
            let length = (self.spill.len() - self.offset).min(io.capacity());
            io.outgoing(|bytes| bytes[..length].copy_from_slice(&self.spill[self.offset..self.offset + length]))?;
            self.offset += length;
            self.staged = length;
            if self.offset == self.spill.len() {
                self.spill.clear();
                self.offset = 0;
            }
        }
        if self.staged != 0 {
            io.submit(self.staged)?;
            self.sending = true;
            self.staged = 0;
        }
        Ok(())
    }

    pub(super) fn poll_flush(&mut self, io: &mut impl TlsTransport, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.sending {
                ready!(io.poll_sent(cx))?;
                self.sending = false;
            }
            self.submit(io)?;
            if !self.sending {
                return Poll::Ready(Ok(()));
            }
        }
    }
}
