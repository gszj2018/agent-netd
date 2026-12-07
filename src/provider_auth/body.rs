//! Stream body data without buffering complete messages or forwarding trailers.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};

use http_body_util::{BodyExt, Empty, combinators::UnsyncBoxBody};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use crate::audit::{Event, Outcome};

#[cfg(test)]
#[path = "../unit_tests/provider_auth/body_tests.rs"]
mod tests;

pub(super) struct Completion {
    request_id: u64,
    status: Option<u16>,
    result: Outcome,
    duration_ms: u128,
    // Keep the admission slot occupied until this record is consumed.
    _permit: OwnedSemaphorePermit,
}

impl Completion {
    pub(super) fn event(&self, shutdown: bool) -> Event {
        Event::HttpEnd {
            request_id: self.request_id,
            status: self.status,
            result: if shutdown && matches!(self.result, Outcome::Cancelled) {
                Outcome::Shutdown
            } else {
                self.result
            },
            duration_ms: self.duration_ms,
        }
    }
}

pub(super) struct RequestGuard {
    pub(super) id: u64,
    pub(super) status: Option<u16>,
    result: Outcome,
    start: Instant,
    completion: Option<(mpsc::UnboundedSender<Completion>, OwnedSemaphorePermit)>,
}

impl RequestGuard {
    pub(super) fn new(id: u64, sender: mpsc::UnboundedSender<Completion>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            id,
            status: None,
            result: Outcome::Cancelled,
            start: Instant::now(),
            completion: Some((sender, permit)),
        }
    }

    pub(super) fn finish(&mut self, result: Outcome) {
        self.result = result;
        if let Some((sender, permit)) = self.completion.take() {
            let _ = sender.send(Completion {
                request_id: self.id,
                status: self.status,
                result,
                duration_ms: self.start.elapsed().as_millis(),
                _permit: permit,
            });
        }
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.finish(self.result);
    }
}

pub(super) struct ProxyBody {
    inner: UnsyncBoxBody<Bytes, hyper::Error>,
    counter: Option<Arc<AtomicU64>>,
    completion: Option<RequestGuard>,
}

impl ProxyBody {
    pub(super) fn incoming(body: Incoming, counter: Arc<AtomicU64>, completion: Option<RequestGuard>) -> Self {
        let mut body = Self {
            inner: body.boxed_unsync(),
            counter: Some(counter),
            completion,
        };
        if body.inner.is_end_stream() {
            body.finish(Outcome::Completed);
        }
        body
    }

    pub(super) fn empty() -> Self {
        Self {
            inner: Empty::<Bytes>::new().map_err(|never| match never {}).boxed_unsync(),
            counter: None,
            completion: None,
        }
    }

    fn finish(&mut self, result: Outcome) {
        if let Some(mut completion) = self.completion.take() {
            completion.finish(result);
        }
    }
}

impl Drop for ProxyBody {
    fn drop(&mut self) {
        if self.inner.is_end_stream() {
            self.finish(Outcome::Completed);
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        loop {
            return match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) if frame.is_data() => {
                    if let Some(counter) = &self.counter {
                        let length = frame.data_ref().map_or(0, Bytes::len) as u64;
                        let _ = counter
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_add(length)));
                    }
                    if self.inner.is_end_stream() {
                        self.finish(Outcome::Completed);
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(error))) => {
                    self.finish(Outcome::HttpError);
                    Poll::Ready(Some(Err(error)))
                }
                Poll::Ready(None) => {
                    self.finish(Outcome::Completed);
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            };
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
