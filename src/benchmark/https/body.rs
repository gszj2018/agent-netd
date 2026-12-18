//! Generate downloads on demand from a single shared pattern cycle.

use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use hyper::{
    Method, Response, StatusCode,
    body::{Body, Bytes, Frame, SizeHint},
    header::{ALLOW, CONTENT_LENGTH, CONTENT_TYPE},
};

use crate::benchmark::pattern;

#[cfg(test)]
#[path = "../../unit_tests/benchmark/https/body_tests.rs"]
mod tests;

pub(super) const PATH: &str = "/benchmark.bin";

#[derive(Clone)]
pub(super) struct Download {
    cycle: Bytes,
    remaining: u64,
}

impl Download {
    pub(super) fn new(size: u64) -> Self {
        Self {
            cycle: pattern::cycle().into(),
            remaining: size,
        }
    }

    pub(super) fn response(&self, method: &Method, path: &str) -> Response<Self> {
        let response = Response::builder();
        let response = if path != PATH {
            response.status(StatusCode::NOT_FOUND)
        } else if method != Method::GET {
            response.status(StatusCode::METHOD_NOT_ALLOWED).header(ALLOW, "GET")
        } else {
            return response
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_LENGTH, self.remaining)
                .body(self.clone())
                .expect("valid download headers");
        };
        response
            .body(Self {
                cycle: Bytes::new(),
                remaining: 0,
            })
            .expect("valid error response")
    }
}

impl Body for Download {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.is_end_stream() {
            return Poll::Ready(None);
        }
        // Every frame except the last is exactly one cycle, so the next starts at offset zero.
        let length = self.remaining.min(self.cycle.len() as u64);
        self.remaining -= length;
        Poll::Ready(Some(Ok(Frame::data(self.cycle.slice(..length as usize)))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}
