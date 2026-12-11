//! Bidirectional RIO transfer on the existing connected sockets and request queues.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use windows_sys::Win32::Networking::WinSock::{RIO_RQ, RIORESULT};

use crate::relay::TransferStats;

use super::{
    super::{
        control::{Reply, TransferResult, stopped_error},
        resources::{Api, CompletionQueue, RegisteredBuffer, invalid_completion},
        stream::{Prefix, RioStream},
    },
    connection::Connection,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/transfer_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Receive,
    Send { offset: u32, length: u32 },
}

impl Operation {
    fn context(self, direction: usize) -> usize {
        // Contexts are opaque integer tokens; zero is never used.
        direction * 2 + if matches!(self, Self::Receive) { 1 } else { 2 }
    }

    fn socket(self, direction: usize) -> usize {
        if matches!(self, Self::Receive) {
            direction
        } else {
            1 - direction
        }
    }
}

struct Direction {
    buffer: RegisteredBuffer,
    pending: Option<Operation>,
    eof: bool,
}

impl Direction {
    fn new(api: Api, capacity: u32) -> io::Result<Self> {
        Ok(Self {
            buffer: RegisteredBuffer::new(api, capacity)?,
            pending: None,
            eof: false,
        })
    }

    fn submit(&mut self, rq: RIO_RQ, direction: usize, operation: Operation) -> io::Result<()> {
        let (send, offset, length) = match operation {
            Operation::Receive => (false, 0, self.buffer.capacity()),
            Operation::Send { offset, length } => (true, offset, length),
        };
        self.buffer
            .submit(rq, send, offset, length, operation.context(direction))?;
        self.pending = Some(operation);
        Ok(())
    }

    fn complete(&mut self, direction: usize, completion: &RIORESULT) -> io::Result<Operation> {
        let operation = self.pending.ok_or_else(invalid_completion)?;
        if completion.RequestContext != operation.context(direction) as u64 {
            return Err(invalid_completion());
        }
        self.pending = None;
        self.buffer.complete();
        if completion.Status == 0 {
            let length = match operation {
                Operation::Receive => self.buffer.capacity(),
                Operation::Send { length, .. } => length,
            };
            if completion.BytesTransferred > length {
                return Err(invalid_completion());
            }
        }
        Ok(operation)
    }
}

pub(super) struct TransferState {
    // Connections close their sockets before directions can drop registered memory.
    connections: [Connection; 2],
    directions: Option<[Direction; 2]>,
    streams: [RioStream; 2],
    cancelled: Arc<AtomicBool>,
    result: Reply<TransferResult>,
    stats: TransferStats,
    closing: Option<io::Result<()>>,
}

impl TransferState {
    pub(super) fn new(
        connections: [Connection; 2],
        streams: [RioStream; 2],
        cancelled: Arc<AtomicBool>,
        result: Reply<TransferResult>,
    ) -> Self {
        Self {
            connections,
            directions: None,
            streams,
            cancelled,
            result,
            stats: TransferStats::default(),
            closing: None,
        }
    }

    pub(super) fn ids(&self) -> [usize; 2] {
        self.connections.each_ref().map(|connection| connection.id)
    }

    pub(super) fn start(&mut self, api: Api, capacity: u32) {
        if self.cancelled() {
            self.close(Ok(()));
            return;
        }
        let result = (|| {
            let prefixes = [self.connections[0].take_prefix()?, self.connections[1].take_prefix()?];
            self.directions = Some([Direction::new(api, capacity)?, Direction::new(api, capacity)?]);
            for (direction, prefix) in prefixes.into_iter().enumerate() {
                match prefix {
                    Prefix::Empty => self.receive(direction)?,
                    Prefix::Bytes { buffer, remaining } => {
                        let length = u32::try_from(remaining.len()).map_err(io::Error::other)?;
                        let target = &mut self.directions.as_mut().unwrap()[direction].buffer;
                        if length == 0 || length > target.capacity() {
                            return Err(invalid_completion());
                        }
                        buffer.with_bytes(|bytes| {
                            target.bytes_mut()[..remaining.len()].copy_from_slice(&bytes[remaining]);
                        });
                        self.send(direction, 0, length)?;
                    }
                    Prefix::Eof => self.eof(direction)?,
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.close(Err(error));
        }
        self.check_eof();
    }

    fn receive(&mut self, direction: usize) -> io::Result<()> {
        self.directions.as_mut().unwrap()[direction].submit(
            self.connections[direction].queue,
            direction,
            Operation::Receive,
        )
    }

    fn send(&mut self, direction: usize, offset: u32, length: u32) -> io::Result<()> {
        self.directions.as_mut().unwrap()[direction].submit(
            self.connections[1 - direction].queue,
            direction,
            Operation::Send { offset, length },
        )
    }

    fn eof(&mut self, direction: usize) -> io::Result<()> {
        self.directions.as_mut().unwrap()[direction].eof = true;
        self.connections[1 - direction].shutdown_write()
    }

    fn check_eof(&mut self) {
        if self.closing.is_none()
            && self
                .directions
                .as_ref()
                .is_some_and(|directions| directions.iter().all(|direction| direction.eof))
        {
            self.close(Ok(()));
        }
    }

    pub(super) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.result.is_closed()
            || self.connections.iter().any(Connection::cancelled)
    }

    pub(super) fn close(&mut self, result: io::Result<()>) {
        if self.closing.is_none() {
            self.closing = Some(result);
            // RQs close with their sockets. Keep buffers and queue tracking until all
            // accepted operations have been dequeued, including cancellation completions.
            for connection in &mut self.connections {
                connection.close(stopped_error());
            }
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.connections.iter().any(Connection::pending)
            || self
                .directions
                .as_ref()
                .is_some_and(|directions| directions.iter().any(|direction| direction.pending.is_some()))
    }

    pub(super) fn finished(&self) -> bool {
        self.closing.is_some() && !self.pending()
    }

    pub(super) fn completed(&mut self, completion: RIORESULT) -> io::Result<()> {
        let socket_id = usize::try_from(completion.SocketContext).map_err(|_| invalid_completion())?;
        let Some(directions) = &mut self.directions else {
            // If entry failed before transfer initialization, drain any remaining
            // ordinary protocol requests using their original completion contexts.
            return self
                .connections
                .iter_mut()
                .find(|connection| connection.id == socket_id)
                .ok_or_else(invalid_completion)?
                .completed(completion);
        };
        let direction = match completion.RequestContext {
            1 | 2 => 0,
            3 | 4 => 1,
            _ => return Err(invalid_completion()),
        };
        let pending = directions[direction].pending.ok_or_else(invalid_completion)?;
        if self.connections[pending.socket(direction)].id != socket_id {
            return Err(invalid_completion());
        }
        let operation = directions[direction].complete(direction, &completion)?;
        let count = completion.BytesTransferred;
        if completion.Status == 0 && matches!(operation, Operation::Send { .. }) {
            let written = if direction == 0 {
                &mut self.stats.client_to_target
            } else {
                &mut self.stats.target_to_client
            };
            *written = written.saturating_add(u64::from(count));
        }
        if self.closing.is_some() {
            return Ok(());
        }
        if completion.Status != 0 {
            self.close(Err(io::Error::from_raw_os_error(completion.Status)));
            return Ok(());
        }
        let result = match operation {
            Operation::Receive if count == 0 => self.eof(direction),
            Operation::Receive => self.send(direction, 0, count),
            Operation::Send { .. } if count == 0 => Err(io::ErrorKind::WriteZero.into()),
            Operation::Send { offset, length } => match remaining_send(offset, length, count) {
                Some((offset, length)) => self.send(direction, offset, length),
                None => self.receive(direction),
            },
        };
        if let Err(error) = result {
            self.close(Err(error));
        }
        self.check_eof();
        Ok(())
    }

    pub(super) fn finish(self, cq: &mut CompletionQueue) {
        assert!(self.finished());
        let Self {
            connections,
            directions,
            streams,
            result,
            stats,
            closing,
            ..
        } = self;
        drop(directions);
        for connection in connections {
            connection.retire(cq);
        }
        drop(streams);
        let _ = result.send(Ok(TransferResult {
            result: closing.unwrap(),
            stats,
        }));
    }

    pub(super) fn fail(mut self) {
        self.close(Err(stopped_error()));
        let Self {
            connections,
            directions,
            streams,
            result,
            stats,
            ..
        } = self;
        drop(directions);
        drop(connections);
        drop(streams);
        let _ = result.send(Ok(TransferResult {
            result: Err(stopped_error()),
            stats,
        }));
    }
}

fn remaining_send(offset: u32, length: u32, count: u32) -> Option<(u32, u32)> {
    if count == length {
        None
    } else {
        Some((offset + count, length - count))
    }
}
