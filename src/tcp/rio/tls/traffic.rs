//! TLS slot ownership from the first handshake record. Only the worker touches native requests.

use std::{
    collections::VecDeque,
    io,
    ops::Range,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use super::super::{clone_error, resources::BufferSlot, stream::Prefix};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/tls/traffic_tests.rs"]
mod tests;

pub(in crate::tcp::rio) struct Received {
    pub(in crate::tcp::rio) index: usize,
    pub(in crate::tcp::rio) buffer: Arc<BufferSlot>,
    pub(in crate::tcp::rio) range: Range<usize>,
}

struct State {
    free_reads: VecDeque<usize>,
    received: VecDeque<Received>,
    read_claimed: bool,
    stopped: bool,
    free_writes: VecDeque<(usize, Arc<BufferSlot>)>,
    queued: VecDeque<(usize, u32)>,
    write_claimed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
    failure: Option<io::Error>,
}

impl State {
    fn stop_receiving(&mut self) {
        self.stopped = true;
        self.received.clear();
        self.reader = None;
    }

    fn check(&self) -> io::Result<()> {
        match &self.failure {
            Some(error) => Err(clone_error(error)),
            None => Ok(()),
        }
    }
}

pub(in crate::tcp::rio) struct Traffic(Mutex<State>);

impl Traffic {
    pub(in crate::tcp::rio) fn new(prefix: Prefix, writes: [Arc<BufferSlot>; 2]) -> Self {
        let mut free_reads = VecDeque::from([1, 0]);
        let mut received = VecDeque::with_capacity(2);
        let stopped = matches!(prefix, Prefix::Eof);
        if let Prefix::Bytes { buffer, remaining } = prefix {
            // The ordinary receive owns slot zero until its unread suffix is consumed.
            free_reads.pop_back();
            received.push_back(Received {
                index: 0,
                buffer,
                range: remaining,
            });
        }
        let [first, second] = writes;
        Self(Mutex::new(State {
            free_reads,
            received,
            read_claimed: false,
            stopped,
            free_writes: VecDeque::from([(0, first), (1, second)]),
            queued: VecDeque::with_capacity(2),
            write_claimed: false,
            reader: None,
            writer: None,
            failure: None,
        }))
    }

    pub(in crate::tcp::rio) fn take(&self, can_read: bool, can_write: bool) -> (Option<usize>, Option<(usize, u32)>) {
        let mut state = self.0.lock().unwrap();
        let read = if can_read && !state.stopped {
            state.free_reads.pop_front()
        } else {
            None
        };
        let write = if can_write { state.queued.pop_front() } else { None };
        // From take through completion (including submission and short-send retries), the
        // worker must pump this direction again or fail it. Clear the claim under this same
        // lock before that next pump so a later publisher cannot miss an idle worker.
        state.read_claimed |= read.is_some();
        state.write_claimed |= write.is_some();
        (read, write)
    }

    pub(in crate::tcp::rio) fn received(&self, chunk: Option<Received>) {
        let mut state = self.0.lock().unwrap();
        state.read_claimed = false;
        if state.stopped {
            return;
        }
        if let Some(chunk) = chunk {
            state.received.push_back(chunk);
        } else {
            state.stopped = true;
        }
        let waker = state.reader.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn poll_receive(&self, waker: Option<&Waker>) -> Poll<io::Result<Option<Received>>> {
        let mut state = self.0.lock().unwrap();
        if let Some(chunk) = state.received.pop_front() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        if state.stopped {
            return Poll::Ready(Ok(None));
        }
        state.check()?;
        if let Some(waker) = waker {
            state.reader = Some(waker.clone());
        }
        Poll::Pending
    }

    #[must_use = "wake the worker if it does not already own a receive"]
    pub(in crate::tcp::rio) fn release(&self, index: usize) -> bool {
        let mut state = self.0.lock().unwrap();
        if state.stopped || state.failure.is_some() {
            return false;
        }
        state.free_reads.push_back(index);
        !state.read_claimed
    }

    pub(in crate::tcp::rio) fn stop_receiving(&self) {
        self.0.lock().unwrap().stop_receiving();
    }

    pub(in crate::tcp::rio) fn begin_drain(&self) {
        let mut state = self.0.lock().unwrap();
        state.stop_receiving();
        // Leave queued ciphertext in order for the worker. No encoder will reuse a completed slot.
        state.free_writes.clear();
        state.writer = None;
    }

    pub(in crate::tcp::rio) fn poll_write(&self, cx: &mut Context<'_>, drain: bool) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.check()?;
        if state.free_writes.len() >= if drain { 2 } else { 1 } {
            return Poll::Ready(Ok(()));
        }
        state.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(in crate::tcp::rio) fn outgoing(&self) -> io::Result<Arc<BufferSlot>> {
        let state = self.0.lock().unwrap();
        state.check()?;
        let (_, slot) = state
            .free_writes
            .front()
            .expect("RIO TLS encoding requires a writable slot");
        Ok(slot.clone())
    }

    pub(in crate::tcp::rio) fn submit(&self, length: u32) -> io::Result<bool> {
        let mut state = self.0.lock().unwrap();
        // Only one encoder exists. Completions append at the back, so the front is
        // still the allocation just encoded, unless a concurrent close invalidated it.
        state.check()?;
        let (index, _) = state
            .free_writes
            .pop_front()
            .expect("RIO TLS submission requires a writable slot");
        state.queued.push_back((index, length));
        Ok(!state.write_claimed)
    }

    pub(in crate::tcp::rio) fn sent(&self, index: usize, slot: Arc<BufferSlot>) {
        let mut state = self.0.lock().unwrap();
        state.write_claimed = false;
        state.free_writes.push_back((index, slot));
        let waker = state.writer.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(in crate::tcp::rio) fn fail(&self, error: &io::Error) {
        let mut state = self.0.lock().unwrap();
        state.failure = Some(clone_error(error));
        state.queued.clear();
        state.free_writes.clear();
        let waiting = [state.reader.take(), state.writer.take()];
        drop(state);
        for waker in waiting.into_iter().flatten() {
            waker.wake();
        }
    }
}
