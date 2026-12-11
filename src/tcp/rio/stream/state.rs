//! Shared state for cancellation-safe ordinary reads, writes and shutdown.

use std::{
    io, mem,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker, ready},
};

use tokio::io::ReadBuf;

use super::super::{control::Control, resources::BufferSlot};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/stream/state_tests.rs"]
mod tests;

fn clone_error(error: &io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(error.kind(), error.to_string()),
    }
}

enum ReadState {
    Idle,
    Requested(u32),
    InFlight,
    Ready {
        buffer: Arc<BufferSlot>,
        remaining: Range<usize>,
    },
    Eof,
}

enum WriteState {
    Idle,
    Prepare(u32),
    Preparing,
    Requested(u32),
    InFlight,
}

impl WriteState {
    fn has_data(&self) -> bool {
        matches!(self, Self::Requested(_) | Self::InFlight)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    Open,
    Requested,
    InFlight,
    Closed,
}

struct State {
    read: ReadState,
    write: WriteState,
    write_buffer: Option<Arc<BufferSlot>>,
    shutdown: Shutdown,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    failure: Option<io::Error>,
}

pub(in crate::tcp::rio) struct Requests {
    pub(in crate::tcp::rio) read: Option<u32>,
    pub(in crate::tcp::rio) prepare_write: Option<u32>,
    pub(in crate::tcp::rio) write: Option<u32>,
    pub(in crate::tcp::rio) shutdown: bool,
}

pub(in crate::tcp::rio) enum Prefix {
    Empty,
    Bytes {
        buffer: Arc<BufferSlot>,
        remaining: Range<usize>,
    },
    Eof,
}

pub(in crate::tcp::rio) struct IoState {
    state: Mutex<State>,
    buffer_size: u32,
}

impl IoState {
    pub(in crate::tcp::rio) fn new(buffer_size: u32) -> Self {
        Self {
            state: Mutex::new(State {
                read: ReadState::Idle,
                write: WriteState::Idle,
                write_buffer: None,
                shutdown: Shutdown::Open,
                read_waker: None,
                write_waker: None,
                failure: None,
            }),
            buffer_size,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("RIO I/O state mutex poisoned")
    }

    pub(super) fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        control: &Control,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.lock();
        match &mut state.read {
            ReadState::Ready { buffer, remaining } => {
                let length = remaining.len().min(buf.remaining());
                buffer.with_bytes(|bytes| buf.put_slice(&bytes[remaining.start..remaining.start + length]));
                remaining.start += length;
                if Range::is_empty(remaining) {
                    state.read = ReadState::Idle;
                }
                return Poll::Ready(Ok(()));
            }
            ReadState::Eof => return Poll::Ready(Ok(())),
            _ => {}
        }
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        let submit = matches!(state.read, ReadState::Idle);
        if submit {
            state.read = ReadState::Requested(buf.remaining().min(self.buffer_size as usize) as u32);
        }
        state.read_waker = Some(cx.waker().clone());
        drop(state);
        if submit {
            control.wake();
        }
        Poll::Pending
    }

    pub(super) fn poll_write(&self, cx: &mut Context<'_>, bytes: &[u8], control: &Control) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if state.shutdown != Shutdown::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !matches!(state.write, WriteState::Idle) {
            state.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let count = bytes.len().min(self.buffer_size as usize);
        let length = count as u32;
        if let Some(buffer) = state.write_buffer.as_ref().filter(|buffer| buffer.capacity() >= length) {
            buffer.copy_from(&bytes[..count]);
            state.write = WriteState::Requested(length);
            drop(state);
            control.wake();
            Poll::Ready(Ok(count))
        } else {
            // Preparation accepts no bytes. A later poll may supply a different slice
            // or require another capacity after the original write was cancelled.
            state.write = WriteState::Prepare(length);
            state.write_waker = Some(cx.waker().clone());
            drop(state);
            control.wake();
            Poll::Pending
        }
    }

    pub(super) fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if !state.write.has_data() {
            Poll::Ready(Ok(()))
        } else {
            state.write_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    pub(super) fn poll_shutdown(&self, cx: &mut Context<'_>, control: &Control) -> Poll<io::Result<()>> {
        ready!(self.poll_flush(cx))?;
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if state.shutdown == Shutdown::Closed {
            return Poll::Ready(Ok(()));
        }
        let submit = state.shutdown == Shutdown::Open;
        if submit {
            state.shutdown = Shutdown::Requested;
        }
        state.write_waker = Some(cx.waker().clone());
        drop(state);
        if submit {
            control.wake();
        }
        Poll::Pending
    }

    pub(in crate::tcp::rio) fn take_requests(&self) -> Requests {
        let mut state = self.lock();
        let read = if let ReadState::Requested(length) = state.read {
            state.read = ReadState::InFlight;
            Some(length)
        } else {
            None
        };
        let (prepare_write, write) = match state.write {
            WriteState::Prepare(length) => {
                state.write = WriteState::Preparing;
                (Some(length), None)
            }
            WriteState::Requested(length) => {
                state.write = WriteState::InFlight;
                (None, Some(length))
            }
            _ => (None, None),
        };
        let shutdown = state.shutdown == Shutdown::Requested;
        if shutdown {
            state.shutdown = Shutdown::InFlight;
        }
        Requests {
            read,
            prepare_write,
            write,
            shutdown,
        }
    }

    pub(in crate::tcp::rio) fn received(&self, data: Option<(Arc<BufferSlot>, usize)>) {
        let mut state = self.lock();
        assert!(matches!(state.read, ReadState::InFlight));
        state.read = match data {
            Some((buffer, length)) => ReadState::Ready {
                buffer,
                remaining: 0..length,
            },
            None => ReadState::Eof,
        };
        let waker = state.read_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn prepared(&self, buffer: Arc<BufferSlot>) {
        let mut state = self.lock();
        assert!(matches!(state.write, WriteState::Preparing));
        state.write_buffer = Some(buffer);
        state.write = WriteState::Idle;
        let waker = state.write_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn sent(&self) {
        let mut state = self.lock();
        assert!(matches!(state.write, WriteState::InFlight));
        state.write = WriteState::Idle;
        let waker = state.write_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn shut_down(&self) {
        let mut state = self.lock();
        assert!(state.shutdown == Shutdown::InFlight);
        state.shutdown = Shutdown::Closed;
        let waker = state.write_waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn fail(&self, error: io::Error) {
        let mut state = self.lock();
        if state.failure.is_none() {
            state.failure = Some(error);
        }
        // Drop access to the send buffer, including any queued, unsubmitted write.
        // A previously received result stays readable before returning a terminal error.
        state.write = WriteState::Idle;
        state.write_buffer = None;
        let wakers = [state.read_waker.take(), state.write_waker.take()];
        drop(state);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn take_prefix(&self) -> io::Result<Prefix> {
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Err(clone_error(error));
        }
        if state.write.has_data()
            || state.shutdown != Shutdown::Open
            || matches!(state.read, ReadState::Requested(_) | ReadState::InFlight)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream has unfinished protocol I/O",
            ));
        }
        // No accepted protocol I/O is left in flight. Discard unused preparation
        // requests and preserve even a partially consumed read result.
        state.write = WriteState::Idle;
        state.write_buffer = None;
        state.read_waker = None;
        state.write_waker = None;
        Ok(match mem::replace(&mut state.read, ReadState::Idle) {
            ReadState::Idle => Prefix::Empty,
            ReadState::Ready { buffer, remaining } => Prefix::Bytes { buffer, remaining },
            ReadState::Eof => Prefix::Eof,
            _ => unreachable!(),
        })
    }
}
