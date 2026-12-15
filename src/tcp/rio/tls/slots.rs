use std::{
    borrow::BorrowMut,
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

// The downstream borrows its stream, while a pooled upstream owns it. Neither
// view owns native requests. Prefetched slots can be released as soon as consumed.
pub struct RioBuffers<S: BorrowMut<RioStream>> {
    stream: S,
    input: Option<Arc<BufferSlot>>,
    index: usize,
    remaining: Range<usize>,
    traffic: Option<Arc<Traffic>>,
    started: bool,
}

impl<S: BorrowMut<RioStream> + Send + Unpin> RioBuffers<S> {
    pub(in crate::tcp::rio) fn new(stream: S) -> io::Result<Self> {
        stream.borrow().io.check_idle()?;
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

impl<S: BorrowMut<RioStream>> Drop for RioBuffers<S> {
    fn drop(&mut self) {
        // Also cancel a switch awaiting acknowledgement and a silent prefetch on
        // a borrowed downstream. Waiting for its peer before close would hang drain.
        if self.started {
            let lease = &self.stream.borrow().lease;
            lease.closed.store(true, Ordering::Release);
            lease.control.wake();
        }
    }
}

impl<S: BorrowMut<RioStream> + Send + Unpin> TlsTransport for RioBuffers<S> {
    fn capacity(&self) -> usize {
        self.stream.borrow().io.buffer_size as usize
    }

    async fn start_traffic(&mut self, downstream: bool) -> io::Result<()> {
        self.started = true;
        let stream = self.stream.borrow();
        self.traffic = stream
            .io
            .start_traffic(downstream, self.input.is_some(), &stream.lease.control)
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
        let stream = self.stream.borrow();
        let Some(chunk) = ready!(stream.io.poll_chunk(cx, range.clone(), &stream.lease.control))? else {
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
                self.stream.borrow().lease.control.wake();
            }
        }
    }

    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        let slot = match &self.traffic {
            Some(traffic) => traffic.outgoing()?,
            None => self.stream.borrow().io.outgoing()?,
        };
        Ok(slot.access(access))
    }

    fn submit(&mut self, length: usize) -> io::Result<()> {
        let stream = self.stream.borrow();
        if let Some(traffic) = &self.traffic {
            if !(1..=self.capacity()).contains(&length) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if traffic.submit(length as u32)? {
                stream.lease.control.wake();
            }
            Ok(())
        } else {
            stream.io.submit(length, &stream.lease.control)
        }
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.traffic {
            Some(traffic) => traffic.poll_write(cx, false),
            None => self.stream.borrow().io.poll_flush(cx),
        }
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.traffic {
            Some(traffic) => traffic.poll_write(cx, true),
            None => self.stream.borrow().io.poll_flush(cx),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.stream.borrow();
        stream.io.poll_shutdown(cx, &stream.lease.control)
    }
}
