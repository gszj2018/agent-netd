//! Worker-owned connected socket, request queue and ordinary RIO operations.

use std::{
    io,
    net::Shutdown,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use socket2::Socket;
use windows_sys::Win32::Networking::WinSock::{RIO_RQ, RIORESULT};

use super::super::{
    control::{Client, Lease, Ticket, stopped_error},
    resources::{Api, CompletionQueue, RegisteredBuffer, invalid_completion, local_addr, peer_addr},
    stream::{IoState, Prefix, RioStream},
};

const RECEIVE: usize = 1;
const SEND: usize = 2;

struct SendProgress {
    offset: u32,
    length: u32,
}

pub(super) struct Connection {
    // Close the socket before dropping any potentially in-flight registered memory.
    socket: Option<Socket>,
    read: Option<RegisteredBuffer>,
    write: Option<RegisteredBuffer>,
    reading: Option<u32>,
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
        id: usize,
        socket: Socket,
        client: &Client,
        ticket: Ticket,
    ) -> io::Result<(Self, RioStream)> {
        let resources = (|| {
            Ok::<_, io::Error>((
                local_addr(&socket)?,
                peer_addr(&socket)?,
                cq.request_queue(&socket, id)?,
            ))
        })();
        let (local, peer, queue) = match resources {
            Ok(resources) => resources,
            Err(error) => {
                drop(socket);
                drop(ticket);
                return Err(error);
            }
        };
        let lease = Lease::new(id, client.control.clone());
        let shared = Arc::new(IoState::new(client.buffer_size));
        let stream = RioStream::new(lease, ticket.scope.clone(), local, peer, shared.clone());
        let connection = Self {
            socket: Some(socket),
            read: None,
            write: None,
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

    pub(super) fn process(&mut self, api: Api, capacity: u32) -> io::Result<()> {
        if self.socket.is_none() {
            return Ok(());
        }
        let requests = self.shared.take_requests();
        if let Some(length) = requests.read {
            assert!(self.reading.is_none());
            let buffer = prepare(&mut self.read, api, capacity, length)?;
            buffer.submit(self.queue, false, 0, length, RECEIVE)?;
            self.reading = Some(length);
        }
        if let Some(length) = requests.prepare_write {
            assert!(self.writing.is_none());
            let buffer = prepare(&mut self.write, api, capacity, length)?;
            self.shared.prepared(buffer.share());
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
                let length = self.reading.take().ok_or_else(invalid_completion)?;
                let buffer = self.read.as_mut().unwrap();
                buffer.complete();
                if status == 0 && count > length {
                    return Err(invalid_completion());
                }
                if self.socket.is_none() {
                    return Ok(());
                }
                if status != 0 {
                    Err(io::Error::from_raw_os_error(status))
                } else {
                    let data = (count != 0).then(|| (buffer.share(), count as usize));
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

    pub(super) fn take_prefix(&mut self) -> io::Result<Prefix> {
        if self.pending() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO stream has outstanding protocol requests",
            ));
        }
        let prefix = self.shared.take_prefix()?;
        // The existing RQ stays attached to the connection. Deregister the idle
        // ordinary buffers; the prefix retains the completed read allocation.
        self.read = None;
        self.write = None;
        Ok(prefix)
    }

    pub(super) fn retire(mut self, cq: &mut CompletionQueue) {
        assert!(self.finished());
        let ticket = self.ticket.take();
        drop(self);
        cq.release();
        // Publish the scope drain only after retiring the connection resources and updating CQ tracking.
        drop(ticket);
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close(stopped_error());
    }
}

fn prepare(
    buffer: &mut Option<RegisteredBuffer>,
    api: Api,
    capacity: u32,
    length: u32,
) -> io::Result<&mut RegisteredBuffer> {
    if buffer.as_ref().is_none_or(|buffer| buffer.capacity() < length) {
        *buffer = Some(RegisteredBuffer::new(api, length.next_power_of_two().min(capacity))?);
    }
    Ok(buffer.as_mut().unwrap())
}
