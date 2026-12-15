//! Shared state for cancellation-safe ordinary reads, writes and shutdown.

use std::{
    future::poll_fn,
    io::{self, IoSlice},
    mem,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker, ready},
};

use tokio::sync::oneshot;

use crate::tcp::protocol;

use super::super::{
    clone_error,
    control::{Control, Reply, stopped_error},
    resources::BufferSlot,
    tls::traffic::Traffic,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/stream/state_tests.rs"]
mod tests;

enum ReadState {
    Idle,
    Requested(Range<u32>),
    InFlight,
    Ready {
        buffer: Arc<BufferSlot>,
        remaining: Range<usize>,
    },
    Eof,
}

pub(in crate::tcp::rio) struct Chunk {
    pub(in crate::tcp::rio) buffer: Arc<BufferSlot>,
    pub(in crate::tcp::rio) range: Range<usize>,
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
    upgrade: Option<Upgrade>,
}

impl State {
    fn check_output(&self) -> io::Result<()> {
        if let Some(error) = &self.failure {
            return Err(clone_error(error));
        }
        if self.shutdown != Shutdown::Open || self.write_buffer.is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !matches!(self.write, WriteState::Idle) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    fn check_idle(&self) -> io::Result<()> {
        self.check_output()?;
        if matches!(self.read, ReadState::Requested(_) | ReadState::InFlight) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream has unfinished protocol I/O",
            ));
        }
        Ok(())
    }
}

pub(in crate::tcp::rio) struct Upgrade {
    pub(in crate::tcp::rio) downstream: bool,
    pub(in crate::tcp::rio) held: bool,
    pub(in crate::tcp::rio) write: Arc<BufferSlot>,
    pub(in crate::tcp::rio) result: Reply<Option<Arc<Traffic>>>,
}

pub(in crate::tcp::rio) struct Requests {
    pub(in crate::tcp::rio) upgrade: Option<Upgrade>,
    pub(in crate::tcp::rio) read: Option<Range<u32>>,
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
    pub(in crate::tcp::rio) buffer_size: u32,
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
                upgrade: None,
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

    pub(in crate::tcp::rio) fn check_idle(&self) -> io::Result<()> {
        self.lock().check_idle()
    }

    pub(in crate::tcp::rio) async fn start_traffic(
        &self,
        downstream: bool,
        held: bool,
        control: &Control,
    ) -> io::Result<Option<Arc<Traffic>>> {
        let (result, reply) = oneshot::channel();
        {
            let mut state = self.lock();
            state.check_idle()?;
            // Keep the ordinary path if it still owns a protocol suffix or EOF.
            if !matches!(state.read, ReadState::Idle) {
                return Ok(None);
            }
            // Revoke ordinary access before unlocking, including while a cancelled
            // caller's activation is being processed by the worker.
            let write = state.write_buffer.take().unwrap();
            state.upgrade = Some(Upgrade {
                downstream,
                held,
                write,
                result,
            });
        }
        control.wake();
        reply.await.unwrap_or_else(|_| Err(stopped_error()))
    }

    pub(in crate::tcp::rio) fn keep_single_buffer(&self, write: Arc<BufferSlot>) {
        let mut state = self.lock();
        assert!(state.write_buffer.is_none());
        state.write_buffer = Some(write);
    }

    pub(super) async fn receive<T>(
        &self,
        length: usize,
        exact: bool,
        control: &Control,
        decode: impl FnOnce(&[u8]) -> T,
    ) -> io::Result<T> {
        protocol::check_length(length)?;
        let Some(mut chunk) = poll_fn(|cx| self.poll_chunk(cx, 0..length, control)).await? else {
            return if exact && length != 0 {
                Err(io::ErrorKind::UnexpectedEof.into())
            } else {
                Ok(decode(&[]))
            };
        };
        if !exact || chunk.range.len() == length {
            return Ok(chunk.buffer.access(|bytes| decode(&bytes[chunk.range])));
        }

        // Only a fragmented field needs scratch space. Consume each completed
        // range before allowing the worker to reclaim the receive allocation.
        let mut field = [0; protocol::MAX_FIELD];
        let mut filled = 0;
        loop {
            let end = filled + chunk.range.len();
            chunk
                .buffer
                .with_bytes(|bytes| field[filled..end].copy_from_slice(&bytes[chunk.range]));
            filled = end;
            if filled == length {
                return Ok(decode(&field[..length]));
            }
            chunk = poll_fn(|cx| self.poll_chunk(cx, 0..length - filled, control))
                .await?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
        }
    }

    // Only the exclusive stream consumer can request another receive. It must
    // finish accessing this chunk synchronously before polling again.
    pub(in crate::tcp::rio) fn poll_chunk(
        &self,
        cx: &mut Context<'_>,
        range: Range<usize>,
        control: &Control,
    ) -> Poll<io::Result<Option<Chunk>>> {
        if range.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let mut state = self.lock();
        match &mut state.read {
            ReadState::Ready { buffer, remaining } => {
                let length = remaining.len().min(range.len());
                let chunk = Chunk {
                    buffer: buffer.clone(),
                    range: remaining.start..remaining.start + length,
                };
                remaining.start += length;
                if Range::is_empty(remaining) {
                    state.read = ReadState::Idle;
                }
                return Poll::Ready(Ok(Some(chunk)));
            }
            ReadState::Eof => return Poll::Ready(Ok(None)),
            _ => {}
        }
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if state.write_buffer.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let submit = matches!(state.read, ReadState::Idle);
        if submit {
            let end = range.end.min(self.buffer_size as usize);
            if range.start >= end {
                return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
            }
            state.read = ReadState::Requested(range.start as u32..end as u32);
        }
        state.read_waker = Some(cx.waker().clone());
        drop(state);
        if submit {
            control.wake();
        }
        Poll::Pending
    }

    fn poll_write_vectored(
        &self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
        control: &Control,
    ) -> Poll<io::Result<usize>> {
        let count = self.bounded_len(bufs.iter().map(|buf| buf.len()));
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.lock();
        ready!(Self::poll_writable(&mut state, cx))?;
        state.write_buffer.as_ref().unwrap().with_bytes_mut(|bytes| {
            let mut target = &mut bytes[..count];
            for buf in bufs {
                let length = buf.len().min(target.len());
                let (head, tail) = target.split_at_mut(length);
                head.copy_from_slice(&buf[..length]);
                target = tail;
                if target.is_empty() {
                    break;
                }
            }
        });
        state.write = WriteState::Requested(count as u32);
        drop(state);
        control.wake();
        Poll::Ready(Ok(count))
    }

    fn poll_writable(state: &mut State, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(clone_error(error)));
        }
        if state.shutdown != Shutdown::Open || state.write_buffer.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !matches!(state.write, WriteState::Idle) {
            state.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    pub(super) async fn encode(
        &self,
        length: usize,
        control: &Control,
        encode: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<()> {
        protocol::check_length(length)?;
        if length == 0 {
            return protocol::encode_field(&mut [], encode);
        }
        let slot = poll_fn(|cx| {
            let mut state = self.lock();
            ready!(Self::poll_writable(&mut state, cx))?;
            Poll::Ready(Ok::<_, io::Error>(state.write_buffer.as_ref().unwrap().clone()))
        })
        .await?;
        if length > self.buffer_size as usize {
            let mut field = [0; protocol::MAX_FIELD];
            let bytes = &mut field[..length];
            protocol::encode_field(bytes, encode)?;
            return self.send_segments(&mut [IoSlice::new(bytes)], control).await;
        }
        // The exclusive stream borrow excludes other writers and shutdown. The
        // worker can still close the connection while the encoder runs unlocked.
        slot.access(|bytes| protocol::encode_field(&mut bytes[..length], encode))?;
        self.submit(length, control)
    }

    pub(in crate::tcp::rio) fn outgoing(&self) -> io::Result<Arc<BufferSlot>> {
        let state = self.lock();
        state.check_output()?;
        Ok(state.write_buffer.as_ref().unwrap().clone())
    }

    pub(in crate::tcp::rio) fn submit(&self, length: usize, control: &Control) -> io::Result<()> {
        if !(1..=self.buffer_size as usize).contains(&length) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut state = self.lock();
        state.check_output()?;
        state.write = WriteState::Requested(length as u32);
        drop(state);
        control.wake();
        Ok(())
    }

    pub(super) async fn send_segments(&self, segments: &mut [IoSlice<'_>], control: &Control) -> io::Result<()> {
        let mut segments = protocol::Segments(segments);
        while let Some(bufs) = segments.remaining() {
            let count = poll_fn(|cx| self.poll_write_vectored(cx, bufs, control)).await?;
            segments.advance(count)?;
        }
        Ok(())
    }

    pub(in crate::tcp::rio) fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

    pub(in crate::tcp::rio) fn poll_shutdown(&self, cx: &mut Context<'_>, control: &Control) -> Poll<io::Result<()>> {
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
        let read = if let ReadState::Requested(range) = &state.read {
            let range = range.clone();
            state.read = ReadState::InFlight;
            Some(range)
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
        Requests {
            read,
            write,
            shutdown,
            upgrade: state.upgrade.take(),
        }
    }

    pub(in crate::tcp::rio) fn received(&self, data: Option<(Arc<BufferSlot>, Range<usize>)>) {
        let mut state = self.lock();
        assert!(matches!(state.read, ReadState::InFlight));
        state.read = match data {
            Some((buffer, remaining)) => ReadState::Ready { buffer, remaining },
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
        let upgrade = state
            .upgrade
            .take()
            .map(|request| (request.result, clone_error(state.failure.as_ref().unwrap())));
        drop(state);
        if let Some((result, error)) = upgrade {
            let _ = result.send(Err(error));
        }
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn take_prefix(&self) -> io::Result<Prefix> {
        let mut state = self.lock();
        state.check_idle()?;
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
