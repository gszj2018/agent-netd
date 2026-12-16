//! Exclusive, completion-based transport for TLS ciphertext. Loans cannot escape a callback.

use std::{
    io,
    task::{Context, Poll},
};

pub(in crate::tcp) trait TlsTransport: Send + Unpin {
    // All fixed slots have the same nonzero capacity. Enter with protocol writes
    // flushed. Any completed protocol read prefix is delivered by the first receive.
    fn capacity(&self) -> usize;

    fn stop_receiving(&mut self);

    // Each receive exposes a fresh prefix at offset zero. Polling again replaces only the waker.
    // Zero means TCP EOF. The previous slot must no longer be needed when requesting more input.
    fn poll_receive(&mut self, cx: &mut Context<'_>, limit: usize) -> Poll<io::Result<usize>>;
    // Prefetched input only. None is a miss, not EOF; never start a read or register a waiter.
    fn try_receive(&mut self, limit: usize) -> io::Result<Option<usize>>;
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
