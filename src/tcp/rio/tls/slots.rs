use std::{
    io,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use crate::tcp::{TransferError, tls::unbuffered::TlsTransport};

use super::{
    super::stream::RioStream,
    traffic::{Received, Traffic},
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/tls/slots_tests.rs"]
mod tests;

// The TLS view borrows the downstream stream. Only the worker owns native requests.
pub struct RioBuffers<'a> {
    stream: &'a mut RioStream,
    traffic: Arc<Traffic>,
    input: Option<Received>,
}

impl<'a> RioBuffers<'a> {
    pub(in crate::tcp::rio) async fn new(stream: &'a mut RioStream) -> Result<Self, TransferError> {
        let traffic = stream.io.activate_tls(&stream.lease).await?;
        Ok(Self {
            stream,
            traffic,
            input: None,
        })
    }

    fn receive(&mut self, waker: Option<&Waker>, limit: usize) -> Poll<io::Result<usize>> {
        assert!((1..=self.capacity()).contains(&limit), "invalid RIO TLS receive limit");
        self.release_received();
        if self.input.is_none() {
            let Some(chunk) = ready!(self.traffic.poll_receive(waker))? else {
                return Poll::Ready(Ok(0));
            };
            self.input = Some(chunk);
        }
        let chunk = self.input.as_mut().unwrap();
        let start = chunk.range.start;
        let count = chunk.range.len().min(limit);
        if start != 0 {
            chunk.buffer.access(|bytes| bytes.copy_within(start..start + count, 0));
        }
        chunk.range.start += count;
        Poll::Ready(Ok(count))
    }
}

impl Drop for RioBuffers<'_> {
    fn drop(&mut self) {
        // Relinquish even a partially consumed slot before publishing the handoff.
        drop(self.input.take());
        self.stream.release();
    }
}

impl TlsTransport for RioBuffers<'_> {
    fn capacity(&self) -> usize {
        self.stream.io.buffer_size as usize
    }

    fn stop_receiving(&mut self) {
        self.traffic.stop_receiving();
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, limit: usize) -> Poll<io::Result<usize>> {
        self.receive(Some(cx.waker()), limit)
    }

    fn try_receive(&mut self, limit: usize) -> io::Result<Option<usize>> {
        match self.receive(None, limit)? {
            Poll::Ready(count) => Ok(Some(count)),
            Poll::Pending => Ok(None),
        }
    }

    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        let chunk = self.input.as_ref().expect("RIO TLS input requires a held receive slot");
        Ok(chunk.buffer.access(access))
    }

    fn release_received(&mut self) {
        if let Some(chunk) = self.input.take_if(|chunk| chunk.range.is_empty()) {
            drop(chunk.buffer);
            if self.traffic.release(chunk.index) {
                self.stream.lease.control.wake();
            }
        }
    }

    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        Ok(self.traffic.outgoing()?.access(access))
    }

    fn submit(&mut self, length: usize) -> io::Result<()> {
        assert!((1..=self.capacity()).contains(&length), "invalid RIO TLS send length");
        if self.traffic.submit(length as u32)? {
            self.stream.lease.control.wake();
        }
        Ok(())
    }

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.traffic.poll_write(cx, false)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.traffic.poll_write(cx, true)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.io.poll_shutdown(cx, &self.stream.lease.control)
    }
}
