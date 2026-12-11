//! Shared state for cancellation-safe ordinary reads, writes and shutdown.

use std::{
    io::{self, IoSlice, IoSliceMut},
    mem,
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
    Requested(u32),
    InFlight,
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
    pub(in crate::tcp::rio) fn new(buffer_size: u32, write_buffer: Arc<BufferSlot>) -> Self {
        Self {
            state: Mutex::new(State {
                read: ReadState::Idle,
                write: WriteState::Idle,
                write_buffer: Some(write_buffer),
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

    fn bounded_len(&self, lengths: impl Iterator<Item = usize>) -> usize {
        let limit = self.buffer_size as usize;
        let mut remaining = limit;
        for length in lengths {
            remaining = remaining.saturating_sub(length);
            if remaining == 0 {
                break;
            }
        }
        limit - remaining
    }

    pub(super) fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        control: &Control,
    ) -> Poll<io::Result<()>> {
        self.poll_read_into(cx, buf.remaining(), control, |bytes| buf.put_slice(bytes))
            .map_ok(|_| ())
    }

    pub(super) fn poll_read_vectored(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        control: &Control,
    ) -> Poll<io::Result<usize>> {
        let capacity = self.bounded_len(bufs.iter().map(|buf| buf.len()));
        self.poll_read_into(cx, capacity, control, |mut bytes| {
            for buf in bufs {
                let length = buf.len().min(bytes.len());
                buf[..length].copy_from_slice(&bytes[..length]);
                bytes = &bytes[length..];
                if bytes.is_empty() {
                    break;
                }
            }
        })
    }

    fn poll_read_into(
        &self,
        cx: &mut Context<'_>,
        capacity: usize,
        control: &Control,
        copy: impl FnOnce(&[u8]),
    ) -> Poll<io::Result<usize>> {
        if capacity == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.lock();
        match &mut state.read {
            ReadState::Ready { buffer, remaining } => {
                let length = remaining.len().min(capacity);
                buffer.with_bytes(|bytes| copy(&bytes[remaining.start..remaining.start + length]));
                remaining.start += length;
                if Range::is_empty(remaining) {
                    state.read = ReadState::Idle;
                }
                return Poll::Ready(Ok(length));
            }
            ReadState::Eof => return Poll::Ready(Ok(0)),
            _ => {}
        }
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        let submit = matches!(state.read, ReadState::Idle);
        if submit {
            state.read = ReadState::Requested(capacity.min(self.buffer_size as usize) as u32);
        }
        state.read_waker = Some(cx.waker().clone());
        drop(state);
        if submit {
            control.wake();
        }
        Poll::Pending
    }

    pub(super) fn poll_write(&self, cx: &mut Context<'_>, bytes: &[u8], control: &Control) -> Poll<io::Result<usize>> {
        self.poll_write_from(cx, bytes.len(), control, |target| {
            target.copy_from_slice(&bytes[..target.len()]);
        })
    }

    pub(super) fn poll_write_vectored(
        &self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
        control: &Control,
    ) -> Poll<io::Result<usize>> {
        let count = self.bounded_len(bufs.iter().map(|buf| buf.len()));
        self.poll_write_from(cx, count, control, |mut target| {
            for buf in bufs {
                let length = buf.len().min(target.len());
                let (head, tail) = target.split_at_mut(length);
                head.copy_from_slice(&buf[..length]);
                target = tail;
                if target.is_empty() {
                    break;
                }
            }
        })
    }

    fn poll_write_from(
        &self,
        cx: &mut Context<'_>,
        count: usize,
        control: &Control,
        copy: impl FnOnce(&mut [u8]),
    ) -> Poll<io::Result<usize>> {
        if count == 0 {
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
        let count = count.min(self.buffer_size as usize);
        state
            .write_buffer
            .as_ref()
            .unwrap()
            .with_bytes_mut(|bytes| copy(&mut bytes[..count]));
        state.write = WriteState::Requested(count as u32);
        drop(state);
        control.wake();
        Poll::Ready(Ok(count))
    }

    pub(super) fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if matches!(state.write, WriteState::Idle) {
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
        let write = if let WriteState::Requested(length) = state.write {
            state.write = WriteState::InFlight;
            Some(length)
        } else {
            None
        };
        let shutdown = state.shutdown == Shutdown::Requested;
        if shutdown {
            state.shutdown = Shutdown::InFlight;
        }
        Requests { read, write, shutdown }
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
        if !matches!(state.write, WriteState::Idle)
            || state.shutdown != Shutdown::Open
            || matches!(state.read, ReadState::Requested(_) | ReadState::InFlight)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream has unfinished protocol I/O",
            ));
        }
        // No protocol I/O is left in flight. Release the ordinary send slot and
        // preserve even a partially consumed read result.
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
