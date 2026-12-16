use std::{
    io,
    ops::Range,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, Waker, ready},
};

use crate::tcp::tls::unbuffered::TlsTransport;

use super::{
    super::{resources::BufferSlot, stream::RioStream},
    traffic::Traffic,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/tls/slots_tests.rs"]
mod tests;

// The TLS view borrows the downstream stream. Only the worker owns native requests.
pub struct RioBuffers<'a> {
    stream: &'a mut RioStream,
    input: Option<Arc<BufferSlot>>,
    index: usize,
    remaining: Range<usize>,
    traffic: Option<Arc<Traffic>>,
    started: bool,
}

impl<'a> RioBuffers<'a> {
    pub(in crate::tcp::rio) fn new(stream: &'a mut RioStream) -> io::Result<Self> {
        stream.io.check_idle()?;
        Ok(Self {
            stream,
            input: None,
            index: 0,
            remaining: 0..0,
            traffic: None,
            started: false,
        })
    }

    fn poll_prefetched(&mut self, waker: Option<&Waker>, range: Range<usize>) -> Poll<io::Result<usize>> {
        debug_assert_eq!(range.start, 0);
        if self.remaining.is_empty() {
            self.release_received();
            let Some(chunk) = ready!(self.traffic.as_ref().unwrap().poll_receive(waker))? else {
                return Poll::Ready(Ok(0));
            };
            self.index = chunk.index;
            self.remaining = 0..chunk.length;
            self.input = Some(chunk.buffer);
        }
        let start = self.remaining.start;
        let count = self.remaining.len().min(range.len());
        if start != 0 {
            self.input
                .as_ref()
                .unwrap()
                .access(|bytes| bytes.copy_within(start..start + count, 0));
        }
        self.remaining.start += count;
        Poll::Ready(Ok(count))
    }
}

impl Drop for RioBuffers<'_> {
    fn drop(&mut self) {
        // Also cancel a switch awaiting acknowledgement and a silent prefetch on
        // a borrowed downstream. Waiting for its peer before close would hang drain.
        if self.started {
            let lease = &self.stream.lease;
            lease.closed.store(true, Ordering::Release);
            lease.control.wake();
        }
    }
}

impl TlsTransport for RioBuffers<'_> {
    fn capacity(&self) -> usize {
        self.stream.io.buffer_size as usize
    }

    async fn start_traffic(&mut self) -> io::Result<()> {
        self.started = true;
        self.traffic = self
            .stream
            .io
            .start_traffic(self.input.is_some(), &self.stream.lease.control)
            .await?;
        Ok(())
    }

    fn prefetching(&self) -> bool {
        self.traffic.is_some()
    }

    fn stop_receiving(&mut self) {
        if let Some(traffic) = &self.traffic {
            traffic.stop_receiving();
        }
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>> {
        if range.is_empty() || range.end > self.capacity() {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        if self.prefetching() {
            return self.poll_prefetched(Some(cx.waker()), range);
        }
        self.input = None;
        let Some(chunk) = ready!(self.stream.io.poll_chunk(cx, range.clone(), &self.stream.lease.control))? else {
            return Poll::Ready(Ok(0));
        };
        let count = chunk.range.len();
        if chunk.range.start != range.start {
            // A cancelled protocol read can leave a completed suffix at entry.
            chunk.buffer.access(|bytes| bytes.copy_within(chunk.range, range.start));
        }
        self.input = Some(chunk.buffer);
        Poll::Ready(Ok(count))
    }

    fn try_receive(&mut self, range: Range<usize>) -> io::Result<Option<usize>> {
        match self.poll_prefetched(None, range)? {
            Poll::Ready(count) => Ok(Some(count)),
            Poll::Pending => Ok(None),
        }
    }

    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        Ok(self.input.as_ref().ok_or(io::ErrorKind::InvalidInput)?.access(access))
    }

    fn release_received(&mut self) {
        if let Some(traffic) = &self.traffic
            && self.remaining.is_empty()
            && let Some(input) = self.input.take()
        {
            drop(input);
            if traffic.release(self.index) {
                self.stream.lease.control.wake();
            }
        }
    }

    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        let slot = match &self.traffic {
            Some(traffic) => traffic.outgoing()?,
            None => self.stream.io.outgoing()?,
        };
        Ok(slot.access(access))
    }

    fn submit(&mut self, length: usize) -> io::Result<()> {
        if let Some(traffic) = &self.traffic {
            if !(1..=self.capacity()).contains(&length) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if traffic.submit(length as u32)? {
                self.stream.lease.control.wake();
            }
            Ok(())
        } else {
            self.stream.io.submit(length, &self.stream.lease.control)
        }
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.traffic {
            Some(traffic) => traffic.poll_write(cx, false),
            None => self.stream.io.poll_flush(cx),
        }
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.traffic {
            Some(traffic) => traffic.poll_write(cx, true),
            None => self.stream.io.poll_flush(cx),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.io.poll_shutdown(cx, &self.stream.lease.control)
    }
}
