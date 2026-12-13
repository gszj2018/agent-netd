use std::{
    borrow::BorrowMut,
    io,
    ops::Range,
    sync::Arc,
    task::{Context, Poll, ready},
};

use crate::tcp::tls::unbuffered::TlsTransport;

use super::super::{resources::BufferSlot, stream::RioStream};

// The downstream borrows its stream, while a pooled upstream owns it. The
// exclusive view retains only the completed allocation, not native requests.
pub struct RioBuffers<S> {
    stream: S,
    input: Option<Arc<BufferSlot>>,
}

impl<S: BorrowMut<RioStream>> RioBuffers<S> {
    pub(in crate::tcp::rio) fn new(stream: S) -> io::Result<Self> {
        stream.borrow().io.check_idle()?;
        Ok(Self { stream, input: None })
    }
}

impl<S: BorrowMut<RioStream> + Send + Unpin> TlsTransport for RioBuffers<S> {
    fn capacity(&self) -> usize {
        self.stream.borrow().io.buffer_size as usize
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>> {
        if range.is_empty() || range.end > self.capacity() {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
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

    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        Ok(self.input.as_ref().ok_or(io::ErrorKind::InvalidInput)?.access(access))
    }

    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        Ok(self.stream.borrow().io.outgoing()?.access(access))
    }

    fn submit(&mut self, length: usize) -> io::Result<()> {
        let stream = self.stream.borrow();
        stream.io.submit(length, &stream.lease.control)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.borrow().io.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.stream.borrow();
        stream.io.poll_shutdown(cx, &stream.lease.control)
    }
}
