//! One direction of a transparent transfer. Only the worker submits and retires requests.

use std::{collections::VecDeque, io};

use windows_sys::Win32::Networking::WinSock::RIORESULT;

use super::{
    super::resources::{RegisteredBuffer, invalid_completion},
    connection::{Connection, TransferPrefix},
    pool::BufferPool,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/pipeline_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub(super) direction: usize,
    slot: usize,
    pub(super) send: bool,
}

impl Request {
    fn context(self) -> usize {
        1 + (self.slot << 2) + (self.direction << 1) + usize::from(self.send)
    }

    pub(super) fn decode(completion: &RIORESULT, sockets: [usize; 2]) -> io::Result<Self> {
        let token = usize::try_from(completion.RequestContext)
            .ok()
            .and_then(|value| value.checked_sub(1))
            .ok_or_else(invalid_completion)?;
        let request = Self {
            direction: (token >> 1) & 1,
            slot: token >> 2,
            send: token & 1 != 0,
        };
        if completion.SocketContext != sockets[request.socket()] as u64 {
            return Err(invalid_completion());
        }
        Ok(request)
    }

    fn socket(self) -> usize {
        self.direction ^ usize::from(self.send)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Receive,
    Send { offset: u32, length: u32 },
}

#[derive(Clone, Copy)]
enum Slot {
    Free,
    Ready { offset: u32, length: u32 },
    Eof,
    Pending(Operation),
}

#[derive(PartialEq, Eq)]
enum Input {
    Open,
    EofPending,
    Ended,
}

struct Flow {
    slots: Vec<Slot>,
    free: Vec<usize>,
    // Receive submission order, including gaps whose completions have not yet arrived.
    ordered: VecDeque<usize>,
    depth: usize,
    receiving: usize,
    sending: usize,
    input: Input,
    shut_down: bool,
}

impl Flow {
    fn new(depth: u32) -> Self {
        let depth = depth as usize;
        let slots = 2 * depth;
        Self {
            slots: vec![Slot::Free; slots],
            free: (0..slots).collect(),
            ordered: VecDeque::with_capacity(slots),
            depth,
            receiving: 0,
            sending: 0,
            input: Input::Open,
            shut_down: false,
        }
    }

    fn prefix(&mut self, length: u32) -> usize {
        let slot = self.free.pop().unwrap();
        self.slots[slot] = Slot::Ready { offset: 0, length };
        self.ordered.push_back(slot);
        slot
    }

    // Each accepted request is in flight even if a later submission fails to trigger the batch.
    fn pump(&mut self, mut submit: impl FnMut(usize, Operation, bool) -> io::Result<()>) -> io::Result<()> {
        // Every outstanding receive is in ordered. If they account for the whole queue,
        // there is no ready data or EOF to inspect, even after a send frees capacity.
        while self.ordered.len() > self.receiving && self.sending < self.depth {
            let slot = self.ordered[0];
            match self.slots[slot] {
                Slot::Pending(Operation::Receive) => break,
                Slot::Ready { offset, length } => {
                    if self.input == Input::Ended {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "RIO data after ordered EOF"));
                    }
                    // Defer only if this pump can submit the very next send before a gap, EOF or backpressure.
                    let defer = self.sending + 1 < self.depth
                        && self
                            .ordered
                            .get(1)
                            .is_some_and(|&next| matches!(self.slots[next], Slot::Ready { .. }));
                    let operation = Operation::Send { offset, length };
                    submit(slot, operation, defer)?;
                    self.slots[slot] = Slot::Pending(operation);
                    self.sending += 1;
                }
                Slot::Eof => {
                    self.input = Input::Ended;
                    self.slots[slot] = Slot::Free;
                    self.free.push(slot);
                }
                _ => unreachable!(),
            }
            self.ordered.pop_front();
        }
        if self.input != Input::Open {
            return Ok(());
        }
        // The final receive triggers this refill even when free slots, not depth, limit the batch.
        let count = (self.depth - self.receiving).min(self.free.len());
        for index in 0..count {
            let slot = *self.free.last().unwrap();
            debug_assert!(matches!(self.slots[slot], Slot::Free));
            submit(slot, Operation::Receive, index + 1 < count)?;
            self.free.pop();
            self.slots[slot] = Slot::Pending(Operation::Receive);
            self.ordered.push_back(slot);
            self.receiving += 1;
        }
        Ok(())
    }

    fn retire(&mut self, request: Request, capacity: u32, completion: &RIORESULT) -> io::Result<Operation> {
        let Some(&Slot::Pending(operation)) = self.slots.get(request.slot) else {
            return Err(invalid_completion());
        };
        let (send, limit) = match operation {
            Operation::Receive => (false, capacity),
            Operation::Send { length, .. } => (true, length),
        };
        if request.send != send || (completion.Status == 0 && completion.BytesTransferred > limit) {
            return Err(invalid_completion());
        }
        self.slots[request.slot] = Slot::Free;
        if send {
            self.sending -= 1;
        } else {
            self.receiving -= 1;
        }
        Ok(operation)
    }

    fn advance(&mut self, slot: usize, operation: Operation, count: u32) -> io::Result<()> {
        match operation {
            Operation::Receive if count == 0 => {
                // Stop replenishing immediately, but earlier requests can still hold data.
                if self.input == Input::Open {
                    self.input = Input::EofPending;
                }
                self.slots[slot] = Slot::Eof;
            }
            Operation::Receive => {
                self.slots[slot] = Slot::Ready {
                    offset: 0,
                    length: count,
                }
            }
            Operation::Send { .. } if count == 0 => return Err(io::ErrorKind::WriteZero.into()),
            Operation::Send { offset, length } if count < length => {
                if self.depth > 1 {
                    // Later sends may already be in the byte stream, even if they completed first.
                    return Err(io::Error::other("short RIO send with multiple sends enabled"));
                }
                // A later receive may already be ready. The unsent suffix must go first.
                self.slots[slot] = Slot::Ready {
                    offset: offset + count,
                    length: length - count,
                };
                self.ordered.push_front(slot);
            }
            Operation::Send { .. } => self.free.push(slot),
        }
        Ok(())
    }

    fn needs_immediate_pump(&self) -> bool {
        // Never defer short-write recovery, ordered EOF handling, or a low receive window we can refill.
        self.depth == 1 || self.input != Input::Open || (self.receiving <= self.depth / 2 && !self.free.is_empty())
    }

    fn should_shutdown(&self) -> bool {
        self.input == Input::Ended && !self.shut_down && self.sending == 0 && self.ordered.is_empty()
    }
}

pub(super) struct Pipeline {
    buffers: Vec<RegisteredBuffer>,
    flow: Flow,
    capacity: u32,
}

impl Pipeline {
    pub(super) fn new(pair: [RegisteredBuffer; 2], mut buffers: Vec<RegisteredBuffer>, prefix: TransferPrefix) -> Self {
        let capacity = pair[0].capacity();
        let read = buffers.len();
        buffers.extend(pair);
        let mut flow = Flow::new((buffers.len() / 2) as u32);
        match prefix {
            TransferPrefix::Empty => {}
            TransferPrefix::Eof => flow.input = Input::Ended,
            TransferPrefix::Bytes(remaining) => {
                let slot = flow.prefix(remaining.len() as u32);
                buffers.swap(slot, read);
                if remaining.start != 0 {
                    buffers[slot].bytes_mut().copy_within(remaining, 0);
                }
            }
        }
        Self {
            buffers,
            flow,
            capacity,
        }
    }

    pub(super) fn release(self, pool: &mut BufferPool) {
        assert!(!self.pending());
        pool.release(self.buffers);
    }

    pub(super) fn pump(&mut self, direction: usize, connections: &[Connection; 2]) -> io::Result<()> {
        self.flow.pump(|slot, operation, defer| {
            let (send, offset, length) = match operation {
                Operation::Receive => (false, 0, self.capacity),
                Operation::Send { offset, length } => (true, offset, length),
            };
            let request = Request { direction, slot, send };
            self.buffers[slot].submit(
                connections[request.socket()].queue,
                send,
                offset,
                length,
                request.context(),
                defer,
            )
        })?;
        if self.flow.should_shutdown() {
            connections[1 - direction].shutdown_write()?;
            self.flow.shut_down = true;
        }
        Ok(())
    }

    pub(super) fn retire(&mut self, request: Request, completion: &RIORESULT) -> io::Result<Operation> {
        let operation = self.flow.retire(request, self.capacity, completion)?;
        self.buffers[request.slot].complete();
        Ok(operation)
    }

    pub(super) fn advance(&mut self, request: Request, operation: Operation, count: u32) -> io::Result<bool> {
        self.flow.advance(request.slot, operation, count)?;
        Ok(self.flow.needs_immediate_pump())
    }

    pub(super) fn pending(&self) -> bool {
        self.flow.receiving != 0 || self.flow.sending != 0
    }

    pub(super) fn shut_down(&self) -> bool {
        self.flow.shut_down
    }
}
