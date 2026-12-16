//! Worker-owned connected socket, request queue and protocol/TLS RIO operations.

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
        stream::{IoState, Prefix, RioStream, TlsRequest},
        tls::traffic::{Received, Traffic},
    },
    pool::{BufferPool, resource_shortage},
};

const RECEIVE: usize = 1;
const SEND: usize = 2;

enum Tls {
    Plain,
    Reserved(Box<[RegisteredBuffer; 2]>),
    Active(Box<DoubleBuffers>),
}

impl Tls {
    fn reserve(&mut self, pool: &mut BufferPool) -> io::Result<()> {
        if !matches!(self, Self::Plain) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "RIO TLS already prepared"));
        }
        let pair = pool.connection().map_err(|error| {
            if resource_shortage(&error) {
                io::ErrorKind::OutOfMemory.into()
            } else {
                error
            }
        })?;
        *self = Self::Reserved(Box::new(pair));
        Ok(())
    }

    fn handle(&mut self, request: TlsRequest, pool: &mut BufferPool) -> io::Result<()> {
        match request {
            TlsRequest::Prepare(result) => {
                if result.is_closed() {
                    return Err(stopped_error());
                }
                // A rejected reservation must still allow a plain SOCKS failure reply.
                result.send(self.reserve(pool)).map_err(|_| stopped_error())
            }
            TlsRequest::Activate { prefix, write, result } => {
                if result.is_closed() {
                    return Err(stopped_error());
                }
                let Self::Reserved(pair) = std::mem::replace(self, Self::Plain) else {
                    let _ = result.send(Err(io::Error::new(io::ErrorKind::InvalidInput, "RIO TLS not prepared")));
                    return Err(stopped_error());
                };
                let [read, mut spare] = *pair;
                let traffic = Arc::new(Traffic::new(prefix, [write, spare.share()]));
                *self = Self::Active(Box::new(DoubleBuffers {
                    traffic: traffic.clone(),
                    read,
                    write: spare,
                    read_index: 0,
                    write_index: 0,
                }));
                result.send(Ok(traffic)).map_err(|_| stopped_error())
            }
        }
    }
}

// The active buffers stay in Connection, sharing the ordinary completion and
// short-send path. Only switch a direction after its previous request retired.
struct DoubleBuffers {
    traffic: Arc<Traffic>,
    read: RegisteredBuffer,
    write: RegisteredBuffer,
    read_index: usize,
    write_index: usize,
}

impl DoubleBuffers {
    fn pump(
        &mut self,
        queue: RIO_RQ,
        read: &mut RegisteredBuffer,
        write: &mut RegisteredBuffer,
        reading: &mut Option<Range<u32>>,
        writing: &mut Option<SendProgress>,
    ) -> io::Result<()> {
        let (receive, send) = self.traffic.take(reading.is_none(), writing.is_none());
        if let Some(index) = receive {
            if index != self.read_index {
                std::mem::swap(read, &mut self.read);
                self.read_index = index;
            }
            let length = read.capacity().min(u16::MAX.into());
            read.submit(queue, false, 0, length, RECEIVE + 2 * index, false)?;
            *reading = Some(0..length);
        }
        if let Some((index, length)) = send {
            if index != self.write_index {
                std::mem::swap(write, &mut self.write);
                self.write_index = index;
            }
            write.submit(queue, true, 0, length, SEND + 2 * index, false)?;
            *writing = Some(SendProgress { offset: 0, length });
        }
        Ok(())
    }
}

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
    tls: Tls,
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
            tls: Tls::Plain,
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
            if let Tls::Active(tls) = &self.tls {
                tls.traffic.fail(&error);
            }
            self.shared.fail(error);
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.reading.is_some() || self.writing.is_some()
    }

    pub(super) fn finished(&self) -> bool {
        self.socket.is_none() && !self.pending()
    }

    fn pump_tls(&mut self) -> io::Result<()> {
        if let Tls::Active(tls) = &mut self.tls {
            tls.pump(
                self.queue,
                self.read.as_mut().unwrap(),
                self.write.as_mut().unwrap(),
                &mut self.reading,
                &mut self.writing,
            )?;
        }
        Ok(())
    }

    pub(super) fn process(&mut self, pool: &mut BufferPool) -> io::Result<()> {
        if self.socket.is_none() {
            return Ok(());
        }
        let requests = self.shared.take_requests();
        if let Some(request) = requests.tls {
            assert!(!self.pending());
            self.tls.handle(request, pool)?;
        }
        if let Some(range) = requests.read {
            assert!(self.reading.is_none());
            let buffer = self.read.as_mut().unwrap();
            buffer.submit(self.queue, false, range.start, range.end - range.start, RECEIVE, false)?;
            self.reading = Some(range);
        }
        if let Some(length) = requests.write {
            assert!(self.writing.is_none());
            let buffer = self.write.as_mut().unwrap();
            buffer.submit(self.queue, true, 0, length, SEND, false)?;
            self.writing = Some(SendProgress { offset: 0, length });
        }
        if requests.shutdown {
            assert!(self.writing.is_none());
            self.shutdown_write()?;
            self.shared.shut_down();
        }
        self.pump_tls()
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
        let (read_index, write_index) = match &self.tls {
            Tls::Active(tls) => (tls.read_index, tls.write_index),
            _ => (0, 0),
        };
        let result = match completion.RequestContext {
            value if value == (RECEIVE + 2 * read_index) as u64 => {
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
                    if let Tls::Active(tls) = &self.tls {
                        tls.traffic.received((count != 0).then(|| Received {
                            index: read_index,
                            buffer: buffer.share(),
                            range: 0..count as usize,
                        }));
                    } else {
                        let start = range.start as usize;
                        let data = (count != 0).then(|| (buffer.share(), start..start + count as usize));
                        self.shared.received(data);
                    }
                    Ok(())
                }
            }
            value if value == (SEND + 2 * write_index) as u64 => {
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
                    let slot = buffer.share();
                    if let Tls::Active(tls) = &self.tls {
                        tls.traffic.sent(write_index, slot);
                    } else {
                        self.shared.sent();
                    }
                    Ok(())
                } else {
                    let progress = SendProgress {
                        offset: progress.offset + count,
                        length: progress.length - count,
                    };
                    buffer
                        .submit(
                            self.queue,
                            true,
                            progress.offset,
                            progress.length,
                            SEND + 2 * write_index,
                            false,
                        )
                        .map(|()| {
                            self.writing = Some(progress);
                        })
                }
            }
            _ => return Err(invalid_completion()),
        };
        if let Err(error) = result.and_then(|()| self.pump_tls()) {
            self.close(error);
        }
        Ok(())
    }

    pub(super) fn prepare_transfer(&mut self) -> io::Result<TransferPrefix> {
        if self.pending() || !matches!(self.tls, Tls::Plain) {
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
        let extra = match std::mem::replace(&mut self.tls, Tls::Plain) {
            Tls::Plain => None,
            Tls::Reserved(pair) => Some(*pair),
            Tls::Active(tls) => Some([tls.read, tls.write]),
        };
        drop(self);
        cq.release();
        pool.release(buffers.into_iter().flatten().chain(extra.into_iter().flatten()));
        // Publish the scope drain only after retiring the connection resources and updating CQ tracking.
        drop(ticket);
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close(stopped_error());
    }
}
