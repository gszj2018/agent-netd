//! Exclusive, completion-based transport for TLS ciphertext. Loans cannot escape a callback.

use std::{
    io,
    ops::Range,
    task::{Context, Poll},
};

pub(in crate::tcp) trait TlsTransport: Send + Unpin {
    // All fixed slots have the same nonzero capacity. Enter with protocol writes
    // flushed. Any completed protocol read prefix is delivered by the first receive.
    fn capacity(&self) -> usize;

    // The handshake is drained before the driver requests application traffic slots.
    fn start_traffic(&mut self, downstream: bool) -> impl Future<Output = io::Result<()>> + Send;
    fn prefetching(&self) -> bool;
    fn stop_receiving(&mut self);

    // Pending owns the entire receive slot, even for a nonzero offset. Re-polling
    // the same range replaces the waker, never the request. Zero means TCP EOF.
    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>>;
    // Prefetched input only. None is a miss, not EOF; never start a read or register a waiter.
    fn try_receive(&mut self, range: Range<usize>) -> io::Result<Option<usize>>;
    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R>;
    // No part of the exposed input is needed again. Keep any unexposed transport suffix.
    fn release_received(&mut self);

    // The idle send slot retains staged bytes across loans. Submit rechecks terminal
    // errors and publishes exactly one prefix. Only successful completion restores
    // access. A cancelled waiter does not cancel or replay an accepted prefix.
    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R>;
    fn submit(&mut self, length: usize) -> io::Result<()>;
    // A spare slot can be writable before all previously submitted data has drained.
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    // Successful drain also guarantees a writable slot, without a preceding poll_writable.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}
