//! Shared mailbox state for cancellation-safe ordinary reads, writes and shutdown.

use std::{
    io, mem,
    sync::{Mutex, MutexGuard},
    task::{Context, Poll, Waker, ready},
};

use tokio::io::ReadBuf;
use zeroize::Zeroizing;

use super::super::{control::Control, resources::copy_bytes};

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
    Ready { bytes: Zeroizing<Vec<u8>>, offset: usize },
    Eof,
}

enum WriteState {
    Idle,
    Requested(Zeroizing<Vec<u8>>),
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
    shutdown: Shutdown,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    failure: Option<io::Error>,
}

pub(in crate::tcp::rio) struct Requests {
    pub(in crate::tcp::rio) read: Option<u32>,
    pub(in crate::tcp::rio) write: Option<Zeroizing<Vec<u8>>>,
    pub(in crate::tcp::rio) shutdown: bool,
}

pub(in crate::tcp::rio) enum Prefix {
    Empty,
    Bytes { bytes: Zeroizing<Vec<u8>>, offset: usize },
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
                shutdown: Shutdown::Open,
                read_waker: None,
                write_waker: None,
                failure: None,
            }),
            buffer_size,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Cleanup must still notify a waiting task if the completion worker unwinds.
        self.state.lock().unwrap_or_else(|error| error.into_inner())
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
            ReadState::Ready { bytes, offset } => {
                let length = (bytes.len() - *offset).min(buf.remaining());
                buf.put_slice(&bytes[*offset..*offset + length]);
                *offset += length;
                if *offset == bytes.len() {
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
        // Accept bytes only when ownership is obtained. A cancelled write that returned
        // Pending cannot have accepted any bytes from that invocation's borrowed slice.
        state.write = WriteState::Requested(copy_bytes(&bytes[..count])?);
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
        let write = if matches!(state.write, WriteState::Requested(_)) {
            let WriteState::Requested(bytes) = mem::replace(&mut state.write, WriteState::InFlight) else {
                unreachable!()
            };
            Some(bytes)
        } else {
            None
        };
        let shutdown = state.shutdown == Shutdown::Requested;
        if shutdown {
            state.shutdown = Shutdown::InFlight;
        }
        Requests { read, write, shutdown }
    }

    pub(in crate::tcp::rio) fn received(&self, bytes: Zeroizing<Vec<u8>>) {
        let mut state = self.lock();
        assert!(matches!(state.read, ReadState::InFlight));
        state.read = if bytes.is_empty() {
            ReadState::Eof
        } else {
            ReadState::Ready { bytes, offset: 0 }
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
        // Drop queued, unsubmitted writes (including credential copies). A previously
        // received result stays readable before returning a terminal error.
        state.write = WriteState::Idle;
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
        // No ordinary I/O is left in flight. Preserve even a partially consumed read
        // result in case the previous read was cancelled with a different buffer size.
        state.read_waker = None;
        state.write_waker = None;
        Ok(match mem::replace(&mut state.read, ReadState::Idle) {
            ReadState::Idle => Prefix::Empty,
            ReadState::Ready { bytes, offset } => Prefix::Bytes { bytes, offset },
            ReadState::Eof => Prefix::Eof,
            _ => unreachable!(),
        })
    }
}
