//! Worker-owned connected socket, request queue and ordinary RIO operations.

use std::{
    io,
    net::Shutdown,
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use socket2::Socket;
use windows_sys::Win32::Networking::WinSock::{RIO_RQ, RIORESULT};

use super::{
    super::{
        control::{Client, Lease, Ticket, stopped_error},
        resources::{CompletionQueue, RegisteredBuffer, invalid_completion, local_addr, peer_addr},
        stream::{IoState, Prefix, RioStream},
    },
    pool::BufferPool,
};

const RECEIVE: usize = 1;
const SEND: usize = 2;

pub(super) enum TransferPrefix {
    Empty,
    Bytes(Range<usize>),
    Eof,
}

struct SendProgress {
    offset: u32,
    length: u32,
}

pub(super) struct Connection {
    // Close the socket before dropping any potentially in-flight registered memory.
    socket: Option<Socket>,
    read: Option<RegisteredBuffer>,
    write: Option<RegisteredBuffer>,
    reading: Option<Range<u32>>,
    writing: Option<SendProgress>,
    pub(super) id: usize,
    pub(super) queue: RIO_RQ,
    closed: Arc<AtomicBool>,
    shared: Arc<IoState>,
    ticket: Option<Ticket>,
}

impl Connection {
    pub(super) fn new(
        cq: &mut CompletionQueue,
        pool: &mut BufferPool,
        depth: u32,
        id: usize,
        socket: Socket,
        client: &Client,
        ticket: Ticket,
    ) -> io::Result<(Self, RioStream)> {
        let resources = (|| {
            socket.set_tcp_nodelay(true)?;
            let local = local_addr(&socket)?;
            let peer = peer_addr(&socket)?;
            let pair = pool.connection()?;
            let queue = match cq.request_queue(&socket, id, depth) {
                Ok(queue) => queue,
                Err(error) => {
                    pool.release(pair);
                    return Err(error);
                }
            };
            let [read, mut write] = pair;
            let slot = write.share();
            Ok::<_, io::Error>((local, peer, read, write, slot, queue))
        })();
        let (local, peer, read, write, slot, queue) = match resources {
            Ok(resources) => resources,
            Err(error) => {
                drop(socket);
                drop(ticket);
                return Err(error);
            }
        };
        let lease = Lease::new(id, client.control.clone());
        let shared = Arc::new(IoState::new(client.buffer_size, slot));
        let stream = RioStream::new(lease, ticket.scope.clone(), local, peer, shared.clone());
        let connection = Self {
            socket: Some(socket),
            read: Some(read),
            write: Some(write),
            reading: None,
            writing: None,
            id,
            queue,
            closed: stream.lease.closed.clone(),
            shared,
            ticket: Some(ticket),
        };
        Ok((connection, stream))
    }

    pub(super) fn cancelled(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.ticket.as_ref().unwrap().scope.closing()
    }

    pub(super) fn close(&mut self, error: io::Error) {
        if self.socket.take().is_some() {
            self.shared.fail(error);
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.reading.is_some() || self.writing.is_some()
    }

    pub(super) fn finished(&self) -> bool {
        self.socket.is_none() && !self.pending()
    }

    pub(super) fn process(&mut self) -> io::Result<()> {
        if self.socket.is_none() {
            return Ok(());
        }
        let requests = self.shared.take_requests();
        if let Some(range) = requests.read {
            assert!(self.reading.is_none());
            let buffer = self.read.as_mut().unwrap();
            buffer.submit(self.queue, false, range.start, range.end - range.start, RECEIVE)?;
            self.reading = Some(range);
        }
        if let Some(length) = requests.write {
            assert!(self.writing.is_none());
            let buffer = self.write.as_mut().unwrap();
            buffer.submit(self.queue, true, 0, length, SEND)?;
            self.writing = Some(SendProgress { offset: 0, length });
        }
        if requests.shutdown {
            assert!(self.writing.is_none());
            self.shutdown_write()?;
            self.shared.shut_down();
        }
        Ok(())
    }

    pub(super) fn shutdown_write(&self) -> io::Result<()> {
        self.socket
            .as_ref()
            .ok_or_else(stopped_error)?
            .shutdown(Shutdown::Write)
    }

    pub(super) fn completed(&mut self, completion: RIORESULT) -> io::Result<()> {
        let count = completion.BytesTransferred;
        let status = completion.Status;
        let result = match completion.RequestContext {
            value if value == RECEIVE as u64 => {
                let range = self.reading.take().ok_or_else(invalid_completion)?;
                let buffer = self.read.as_mut().unwrap();
                buffer.complete();
                if status == 0 && count > range.end - range.start {
                    return Err(invalid_completion());
                }
                if self.socket.is_none() {
                    return Ok(());
                }
                if status != 0 {
                    Err(io::Error::from_raw_os_error(status))
                } else {
                    let start = range.start as usize;
                    let data = (count != 0).then(|| (buffer.share(), start..start + count as usize));
                    self.shared.received(data);
                    Ok(())
                }
            }
            value if value == SEND as u64 => {
                let progress = self.writing.take().ok_or_else(invalid_completion)?;
                let buffer = self.write.as_mut().unwrap();
                buffer.complete();
                if status == 0 && count > progress.length {
                    return Err(invalid_completion());
                }
                if self.socket.is_none() {
                    return Ok(());
                }
                if status != 0 {
                    Err(io::Error::from_raw_os_error(status))
                } else if count == 0 {
                    Err(io::ErrorKind::WriteZero.into())
                } else if count == progress.length {
                    buffer.share();
                    self.shared.sent();
                    Ok(())
                } else {
                    let progress = SendProgress {
                        offset: progress.offset + count,
                        length: progress.length - count,
                    };
                    buffer
                        .submit(self.queue, true, progress.offset, progress.length, SEND)
                        .map(|()| {
                            self.writing = Some(progress);
                        })
                }
            }
            _ => return Err(invalid_completion()),
        };
        if let Err(error) = result {
            self.close(error);
        }
        Ok(())
    }

    pub(super) fn prepare_transfer(&mut self) -> io::Result<TransferPrefix> {
        if self.pending() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream has outstanding protocol requests",
            ));
        }
        let read = self.read.as_mut().unwrap();
        let prefix = match self.shared.take_prefix()? {
            Prefix::Empty => TransferPrefix::Empty,
            Prefix::Eof => TransferPrefix::Eof,
            Prefix::Bytes { buffer, remaining } => {
                if remaining.is_empty() || remaining.end > read.capacity() as usize {
                    return Err(invalid_completion());
                }
                drop(buffer);
                TransferPrefix::Bytes(remaining)
            }
        };
        // The stream relinquished both slots. Leave the pair on the connection until both
        // sides have passed this check, so a failed handoff can still retire normally.
        if !read.reclaim() || !self.write.as_mut().unwrap().reclaim() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream buffers still in use",
            ));
        }
        Ok(prefix)
    }

    pub(super) fn take_buffers(&mut self) -> [RegisteredBuffer; 2] {
        [self.read.take().unwrap(), self.write.take().unwrap()]
    }

    pub(super) fn retire(mut self, cq: &mut CompletionQueue, pool: &mut BufferPool) {
        assert!(self.finished());
        let ticket = self.ticket.take();
        let buffers = [self.read.take(), self.write.take()];
        drop(self);
        cq.release();
        pool.release(buffers.into_iter().flatten());
        // Publish the scope drain only after retiring the connection resources and updating CQ tracking.
        drop(ticket);
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close(stopped_error());
    }
}
