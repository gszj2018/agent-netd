//! Exclusive, completion-based transport for TLS ciphertext. Loans cannot escape a callback.

use std::{
    io,
    ops::Range,
    task::{Context, Poll},
};

pub(in crate::tcp) trait TlsTransport: Send + Unpin {
    // Both fixed slots have the same nonzero capacity. Enter with protocol writes
    // flushed. Any completed protocol read prefix is delivered by the first receive.
    fn capacity(&self) -> usize;

    // Pending owns the entire receive slot, even for a nonzero offset. Re-polling
    // the same range replaces the waker, never the request. Zero means TCP EOF.
    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>>;
    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R>;

    // The idle send slot retains staged bytes across loans. Submit rechecks terminal
    // errors and publishes exactly one prefix. Only successful completion restores
    // access. A cancelled waiter does not cancel or replay an accepted prefix.
    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R>;
    fn submit(&mut self, length: usize) -> io::Result<()>;
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}
