//! Bidirectional RIO transfer on the existing connected sockets and request queues.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use windows_sys::Win32::Networking::WinSock::RIORESULT;

use crate::{relay::TransferStats, tcp::TransferError};

use super::{
    super::{
        control::{Reply, TransferResult, stopped_error},
        resources::{CompletionQueue, invalid_completion},
        stream::RioStream,
    },
    connection::Connection,
    pipeline::{Pipeline, Request},
    pool::BufferPool,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/transfer_tests.rs"]
mod tests;

const PUMP_BATCH_SIZE: usize = 8;

// A batch never outlives a contiguous run of this session's dequeued records.
#[derive(Default)]
struct PumpBatch {
    count: usize,
    first: usize,
    both: bool,
}

impl PumpBatch {
    fn schedule(&mut self, direction: usize, urgent: bool) -> bool {
        if self.count == 0 {
            self.first = direction;
        } else if self.first != direction {
            self.both = true;
        }
        self.count += 1;
        urgent || self.count == PUMP_BATCH_SIZE
    }

    fn take(&mut self) -> impl Iterator<Item = usize> {
        let batch = std::mem::take(self);
        (batch.count != 0)
            .then_some(batch.first)
            .into_iter()
            .chain(batch.both.then_some(1 - batch.first))
    }
}

pub(super) struct TransferState {
    // Connections close their sockets before directions can drop registered memory.
    connections: [Connection; 2],
    directions: Option<[Pipeline; 2]>,
    streams: [RioStream; 2],
    cancelled: Arc<AtomicBool>,
    result: Reply<TransferResult>,
    stats: TransferStats,
    closing: Option<Result<(), TransferError>>,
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

    pub(super) fn start(&mut self, pool: &mut BufferPool) {
        if self.cancelled() {
            self.cancel();
            return;
        }
        let result = (|| {
            let client_eof = self.connections[0].prepare_transfer()?;
            let target_eof = self.connections[1].prepare_transfer()?;
            let [forward, reverse] = pool.extensions()?;
            // Install both leases before cancellation or the first submit can interrupt startup.
            self.directions = Some([
                Pipeline::new(self.connections[0].take_buffers(), forward, client_eof),
                Pipeline::new(self.connections[1].take_buffers(), reverse, target_eof),
            ]);
            for index in 0..2 {
                if self.cancelled() {
                    return Err(TransferError::Cancelled);
                }
                self.directions.as_mut().unwrap()[index].pump(index, &self.connections)?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.close(Err(error));
        }
        self.check_eof();
    }

    fn check_eof(&mut self) {
        if self
            .directions
            .as_ref()
            .is_some_and(|directions| directions.iter().all(Pipeline::shut_down))
        {
            self.close(Ok(()));
        }
    }

    pub(super) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self.result.is_closed()
            || self.connections.iter().any(Connection::cancelled)
    }

    pub(super) fn cancel(&mut self) {
        self.close(Err(TransferError::Cancelled));
    }

    fn close(&mut self, result: Result<(), TransferError>) {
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
                .is_some_and(|directions| directions.iter().any(Pipeline::pending))
    }

    pub(super) fn finished(&self) -> bool {
        self.closing.is_some() && !self.pending()
    }

    pub(super) fn complete_run(
        &mut self,
        records: impl Iterator<Item = RIORESULT>,
        stopping: bool,
    ) -> io::Result<usize> {
        let mut batch = PumpBatch::default();
        let mut consumed = 0;
        for record in records {
            if stopping || self.cancelled() {
                self.cancel();
            }
            self.completed(record, &mut batch)?;
            consumed += 1;
            if self.finished() {
                break;
            }
        }
        self.flush(&mut batch);
        Ok(consumed)
    }

    fn flush(&mut self, batch: &mut PumpBatch) {
        for direction in batch.take() {
            if self.closing.is_some() {
                return;
            }
            if self.cancelled() {
                self.cancel();
                return;
            }
            let pipeline = &mut self.directions.as_mut().unwrap()[direction];
            if let Err(error) = pipeline.pump(direction, &self.connections) {
                self.close(Err(error.into()));
            } else if pipeline.shut_down() {
                self.check_eof();
            }
        }
    }

    fn completed(&mut self, completion: RIORESULT, batch: &mut PumpBatch) -> io::Result<()> {
        let sockets = self.ids();
        let Some(directions) = &mut self.directions else {
            // Entry failed before both streams relinquished their protocol requests.
            return self
                .connections
                .iter_mut()
                .find(|connection| connection.id as u64 == completion.SocketContext)
                .ok_or_else(invalid_completion)?
                .completed(completion);
        };
        let request = Request::decode(&completion, sockets)?;
        let pipeline = &mut directions[request.direction];
        let operation = pipeline.retire(request, &completion)?;
        // A successful send still counts during cancellation, but must never restart I/O.
        account(&mut self.stats, request.direction, request.send, &completion);
        if self.closing.is_some() {
            return Ok(());
        }
        if completion.Status != 0 {
            self.close(Err(io::Error::from_raw_os_error(completion.Status).into()));
            return Ok(());
        }
        match pipeline.advance(request, operation, completion.BytesTransferred) {
            Ok(urgent) => {
                if batch.schedule(request.direction, urgent) {
                    self.flush(batch);
                }
            }
            Err(error) => self.close(Err(error.into())),
        }
        Ok(())
    }

    pub(super) fn finish(self, cq: &mut CompletionQueue, pool: &mut BufferPool) {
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
        drop(streams);
        if let Some(directions) = directions {
            for direction in directions {
                direction.release(pool);
            }
        }
        for connection in connections {
            connection.retire(cq, pool);
        }
        let _ = result.send(Ok(TransferResult {
            result: closing.unwrap(),
            stats,
        }));
    }

    pub(super) fn fail(mut self) {
        self.close(Err(stopped_error().into()));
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
            result: Err(stopped_error().into()),
            stats,
        }));
    }
}

fn account(stats: &mut TransferStats, direction: usize, send: bool, completion: &RIORESULT) {
    if send && completion.Status == 0 {
        let written = if direction == 0 {
            &mut stats.client_to_target
        } else {
            &mut stats.target_to_client
        };
        *written = written.saturating_add(u64::from(completion.BytesTransferred));
    }
}
