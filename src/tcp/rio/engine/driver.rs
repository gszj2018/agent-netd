//! Single-owner native connection setup, RIO scheduling and completion processing.

use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use socket2::{Domain, Socket};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use windows_sys::Win32::Networking::WinSock::RIORESULT;

use super::{
    super::{
        control::{
            Client, CloseRequest, CloseSignal, Command, Control, Lease, Reply, Ticket, TransferResult, stopped_error,
        },
        resources::{self, Api, CompletionQueue, Event, NativeRequest, invalid_completion},
        stream::{RioListener, RioStream},
    },
    RioSettings,
    connection::Connection,
    pool::BufferPool,
    transfer::TransferState,
};

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/driver_tests.rs"]
mod tests;

const CONTROL_BATCH_SIZE: usize = 64;
const MAX_WAIT_MS: u32 = 1000;

#[derive(Default)]
struct Deadlines(BTreeSet<(Instant, usize)>);

impl Deadlines {
    fn update(&mut self, id: usize, before: Option<Instant>, after: Option<Instant>) {
        if before == after {
            return;
        }
        if let Some(old) = before {
            assert!(self.0.remove(&(old, id)));
        }
        if let Some(new) = after {
            assert!(self.0.insert((new, id)));
        }
    }

    fn wait_ms(&self, now: Instant) -> u32 {
        let Some(&(deadline, _)) = self.0.first() else {
            return MAX_WAIT_MS;
        };
        let remaining = deadline.saturating_duration_since(now);
        remaining.as_nanos().div_ceil(1_000_000).min(MAX_WAIT_MS.into()) as u32
    }

    fn pop_expired(&mut self, now: Instant) -> Option<usize> {
        let &(deadline, id) = self.0.first()?;
        if deadline > now {
            return None;
        }
        self.0.pop_first();
        Some(id)
    }
}

struct Batch {
    count: usize,
    yield_now: bool,
}

fn drain_completions(settings: RioSettings, mut process: impl FnMut(usize) -> io::Result<Batch>) -> io::Result<()> {
    let mut remaining = settings.completion_budget;
    while remaining != 0 {
        let Batch { count, yield_now } = process(settings.batch_size.min(remaining))?;
        if count == 0 || yield_now {
            break;
        }
        remaining -= count;
    }
    Ok(())
}

// The first record has already been routed. Never skip over another session or ordinary I/O.
fn transfer_run(first: RIORESULT, rest: &[RIORESULT], sockets: [usize; 2]) -> impl Iterator<Item = RIORESULT> + '_ {
    let sockets = sockets.map(|id| id as u64);
    std::iter::once(first).chain(
        rest.iter()
            .copied()
            .take_while(move |record| sockets.contains(&record.SocketContext)),
    )
}

struct Listening {
    socket: Option<Socket>,
    domain: Domain,
    close: Arc<CloseSignal>,
    pending: Option<usize>,
}

enum Setup {
    Accept {
        socket: Option<Socket>,
        listener: usize,
        client: Client,
        result: Reply<RioStream>,
    },
    Connect {
        socket: Option<Socket>,
        client: Client,
        ticket: Ticket,
        permit: OwnedSemaphorePermit,
        result: Reply<RioStream>,
    },
}

struct Native {
    // Drop sockets before an outstanding request retains its memory on fatal exit.
    setup: Setup,
    request: NativeRequest,
}

pub(super) struct Engine {
    // Drop all sockets and requests before the completion queue on abnormal unwinding.
    listeners: HashMap<usize, Listening>,
    native: HashMap<usize, Native>,
    connections: HashMap<usize, Connection>,
    deadlines: Deadlines,
    transfers: HashMap<usize, TransferState>,
    transfer_sockets: HashMap<usize, usize>,
    pool: BufferPool,
    queue: CompletionQueue,
    control: Arc<Control>,
    commands: mpsc::Receiver<Command>,
    settings: RioSettings,
    records: Vec<RIORESULT>,
    next_id: usize,
}

impl Engine {
    pub(super) fn new(
        api: Api,
        control: Arc<Control>,
        settings: RioSettings,
        commands: mpsc::Receiver<Command>,
    ) -> io::Result<Self> {
        let mut records = Vec::new();
        records
            .try_reserve_exact(settings.batch_size)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        records.resize(settings.batch_size, RIORESULT::default());
        let queue = CompletionQueue::new(api, control.port.clone(), settings.queue_size)?;
        Ok(Self {
            listeners: HashMap::new(),
            native: HashMap::new(),
            connections: HashMap::new(),
            deadlines: Deadlines::default(),
            transfers: HashMap::new(),
            transfer_sockets: HashMap::new(),
            pool: BufferPool::new(api, settings),
            queue,
            control,
            commands,
            settings,
            records,
            next_id: 0,
        })
    }

    pub(super) fn run(mut self) -> io::Result<()> {
        let result = self.run_inner();
        self.control.stopping.store(true, Ordering::Release);
        self.commands.close();
        if result.is_err() {
            // Fatal exit cannot establish that native requests have completed. Resource
            // destructors retain memory still referenced by the system, and wake waiters.
            for (_, session) in self.transfers.drain() {
                session.fail();
            }
        }
        result
    }

    fn stopping(&self) -> bool {
        self.control.stopping.load(Ordering::Acquire)
    }

    fn pending(&self) -> bool {
        self.connections.values().any(Connection::pending) || self.transfers.values().any(TransferState::pending)
    }

    fn run_inner(&mut self) -> io::Result<()> {
        loop {
            if self.control.wake_failed.load(Ordering::Acquire) {
                return Err(io::Error::other("RIO control wakeup failed"));
            }
            self.expire(Instant::now());
            if self.stopping()
                && self.listeners.is_empty()
                && self.native.is_empty()
                && self.connections.is_empty()
                && self.transfers.is_empty()
                && self.commands.is_empty()
            {
                return Ok(());
            }
            if !self.queue.armed() && self.pending() {
                self.queue.arm()?;
            }
            match self.control.port.wait(self.deadlines.wait_ms(Instant::now()))? {
                Event::Wake => {
                    self.control.wake_pending.swap(false, Ordering::AcqRel);
                    self.process_control()?;
                }
                Event::Completion(token) => {
                    self.queue.notified(token)?;
                    drain_completions(self.settings, |limit| self.process_completions(limit))?;
                }
                Event::Native { token, result } => self.complete_native(token, result)?,
                Event::Timeout => {}
            }
        }
    }

    fn allocate_id(&mut self) -> io::Result<usize> {
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("RIO socket ID space exhausted"))?;
        Ok(self.next_id)
    }

    fn expire(&mut self, now: Instant) {
        while let Some(id) = self.deadlines.pop_expired(now) {
            let connection = self.connections.get_mut(&id).unwrap();
            connection.close(io::ErrorKind::TimedOut.into());
            if connection.finished() {
                self.retire(id);
            }
        }
    }

    fn retire(&mut self, id: usize) {
        self.connections
            .remove(&id)
            .unwrap()
            .retire(&mut self.queue, &mut self.pool);
    }

    fn process_control(&mut self) -> io::Result<()> {
        let stopping = self.stopping();
        if stopping {
            self.commands.close();
        }
        for listener in self.listeners.values_mut() {
            if stopping || listener.close.get() != CloseRequest::Open {
                drop(listener.socket.take());
            }
        }
        for native in self.native.values_mut() {
            match &mut native.setup {
                Setup::Accept {
                    socket,
                    listener,
                    result,
                    ..
                } => {
                    if stopping
                        || result.is_closed()
                        || self
                            .listeners
                            .get(listener)
                            .is_none_or(|listener| listener.socket.is_none())
                    {
                        drop(socket.take());
                    }
                }
                Setup::Connect {
                    socket, ticket, result, ..
                } => {
                    if stopping || result.is_closed() || ticket.scope.closing() {
                        drop(socket.take());
                    }
                }
            }
        }
        self.listeners
            .retain(|_, listener| listener.socket.is_some() || listener.pending.is_some());
        for connection in self.connections.values_mut() {
            let before = connection.deadline();
            connection.drive(stopping, None, &mut self.pool)?;
            self.deadlines.update(connection.id, before, connection.deadline());
        }
        for session in self.transfers.values_mut() {
            if stopping || session.cancelled() {
                session.close(Ok(()));
            }
        }
        self.finish_closed();
        for _ in 0..CONTROL_BATCH_SIZE {
            let Ok(command) = self.commands.try_recv() else { break };
            match command {
                Command::Bind {
                    address,
                    client,
                    result,
                } => {
                    if !result.is_closed() {
                        let outcome = if stopping {
                            Err(stopped_error())
                        } else {
                            self.bind(address, client)
                        };
                        let _ = result.send(outcome);
                    }
                }
                Command::Accept {
                    listener,
                    client,
                    result,
                } => {
                    if !result.is_closed() {
                        if stopping {
                            let _ = result.send(Err(stopped_error()));
                        } else {
                            self.accept(listener, client, result);
                        }
                    }
                }
                Command::Connect {
                    address,
                    client,
                    ticket,
                    permit,
                    result,
                } => {
                    if !result.is_closed() {
                        if stopping || ticket.scope.closing() {
                            let _ = result.send(Err(stopped_error()));
                        } else {
                            self.connect(address, client, ticket, permit, result);
                        }
                    }
                }
                Command::Transfer {
                    streams,
                    cancelled,
                    result,
                } => self.transfer(streams, cancelled, result, stopping),
            }
        }
        if !self.commands.is_empty() {
            self.control.wake();
        }
        Ok(())
    }

    fn bind(&mut self, address: SocketAddr, client: Client) -> io::Result<RioListener> {
        let id = self.allocate_id()?;
        let socket = resources::bind(address)?;
        let local = resources::local_addr(&socket)?;
        self.control.port.associate(&socket)?;
        let lease = Lease::new(id, self.control.clone());
        self.listeners.insert(
            id,
            Listening {
                socket: Some(socket),
                domain: Domain::for_address(address),
                close: lease.close.clone(),
                pending: None,
            },
        );
        Ok(RioListener::new(lease, client, local))
    }

    fn accept(&mut self, id: usize, client: Client, result: Reply<RioStream>) {
        let started = (|| {
            let listener = self.listeners.get_mut(&id).ok_or_else(stopped_error)?;
            let listening = listener.socket.as_ref().ok_or_else(stopped_error)?;
            assert!(
                listener.pending.is_none(),
                "RIO listener already has a pending AcceptEx"
            );
            let socket = resources::registered_socket(listener.domain)?;
            let request = NativeRequest::accept(self.control.port.clone(), listening, &socket)?;
            listener.pending = Some(request.token());
            Ok((socket, request))
        })();
        match started {
            Ok((socket, request)) => {
                let token = request.token();
                let native = Native {
                    setup: Setup::Accept {
                        socket: Some(socket),
                        listener: id,
                        client,
                        result,
                    },
                    request,
                };
                assert!(self.native.insert(token, native).is_none());
            }
            Err(error) => {
                let _ = result.send(Err(error));
            }
        }
    }

    fn connect(
        &mut self,
        address: SocketAddr,
        client: Client,
        ticket: Ticket,
        permit: OwnedSemaphorePermit,
        result: Reply<RioStream>,
    ) {
        let started = (|| {
            let socket = resources::registered_socket(Domain::for_address(address))?;
            let request = NativeRequest::connect(self.control.port.clone(), &socket, address)?;
            Ok((socket, request))
        })();
        match started {
            Ok((socket, request)) => {
                let token = request.token();
                let native = Native {
                    setup: Setup::Connect {
                        socket: Some(socket),
                        client,
                        ticket,
                        permit,
                        result,
                    },
                    request,
                };
                assert!(self.native.insert(token, native).is_none());
            }
            Err(error) => {
                let _ = result.send(Err(error));
            }
        }
    }

    fn complete_native(&mut self, token: usize, status: io::Result<()>) -> io::Result<()> {
        let Native { setup, request } = self.native.remove(&token).ok_or_else(invalid_completion)?;
        let stopping = self.stopping();
        match setup {
            Setup::Accept {
                socket,
                listener,
                client,
                result,
            } => {
                let state = self.listeners.get_mut(&listener).ok_or_else(invalid_completion)?;
                if state.pending.take() != Some(token) {
                    return Err(invalid_completion());
                }
                let status = request.complete(state.socket.as_ref(), status);
                let connected = (|| {
                    if stopping || result.is_closed() || state.close.get() != CloseRequest::Open {
                        return Err(stopped_error());
                    }
                    status?;
                    let socket = socket.ok_or_else(stopped_error)?;
                    resources::update_accept_context(&socket, state.socket.as_ref().ok_or_else(stopped_error)?)?;
                    Ok(socket)
                })();
                if state.socket.is_none() {
                    self.listeners.remove(&listener);
                }
                let outcome = connected.and_then(|socket| {
                    let ticket = client.scope().ticket()?;
                    self.connected(socket, &client, ticket)
                });
                let _ = result.send(outcome);
            }
            Setup::Connect {
                socket,
                client,
                ticket,
                permit,
                result,
            } => {
                let status = request.complete(socket.as_ref(), status);
                let connected = (|| {
                    if stopping || result.is_closed() || ticket.scope.closing() {
                        return Err(stopped_error());
                    }
                    status?;
                    let socket = socket.ok_or_else(stopped_error)?;
                    resources::update_connect_context(&socket)?;
                    Ok(socket)
                })();
                let outcome = connected.and_then(|socket| self.connected(socket, &client, ticket));
                // Native setup permit is released only after the operation was consumed.
                drop(permit);
                let _ = result.send(outcome);
            }
        }
        Ok(())
    }

    fn connected(&mut self, socket: Socket, client: &Client, ticket: Ticket) -> io::Result<RioStream> {
        let id = match self.allocate_id() {
            Ok(id) => id,
            Err(error) => {
                drop(socket);
                drop(ticket);
                return Err(error);
            }
        };
        let (connection, stream) = Connection::new(
            &mut self.queue,
            &mut self.pool,
            self.settings.depth,
            id,
            socket,
            client,
            ticket,
        )?;
        assert!(self.connections.insert(id, connection).is_none());
        Ok(stream)
    }

    fn transfer(
        &mut self,
        streams: [RioStream; 2],
        cancelled: Arc<AtomicBool>,
        result: Reply<TransferResult>,
        stopping: bool,
    ) {
        let ids = streams.each_ref().map(|stream| stream.lease.id);
        assert_ne!(ids[0], ids[1], "RIO transfer requires distinct streams");
        // A TLS view can relinquish its socket while the borrowed stream facade still exists.
        // Never move such a connection away from its worker-owned drain deadline.
        if ids
            .iter()
            .any(|id| !self.connections.get(id).is_some_and(Connection::can_transfer))
        {
            let _ = result.send(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIO transfer requires two live plain streams",
            )));
            return;
        }
        let connections = ids.map(|id| self.connections.remove(&id).unwrap());
        let mut session = TransferState::new(connections, streams, cancelled, result);
        if stopping {
            session.close(Ok(()));
        } else {
            session.start(&mut self.pool);
        }
        if session.finished() {
            session.finish(&mut self.queue, &mut self.pool);
        } else {
            let id = ids[0];
            for socket in ids {
                assert!(self.transfer_sockets.insert(socket, id).is_none());
            }
            assert!(self.transfers.insert(id, session).is_none());
        }
    }

    fn process_completions(&mut self, limit: usize) -> io::Result<Batch> {
        // A continuously busy CQ may never produce a port timeout.
        self.expire(Instant::now());
        let count = self.queue.dequeue(&mut self.records[..limit])?;
        let stopping = self.stopping();
        let mut index = 0;
        while index < count {
            let completion = self.records[index];
            let id = usize::try_from(completion.SocketContext).map_err(|_| invalid_completion())?;
            if let Some(&transfer) = self.transfer_sockets.get(&id) {
                let session = self.transfers.get_mut(&transfer).ok_or_else(invalid_completion)?;
                let run = transfer_run(completion, &self.records[index + 1..count], session.ids());
                index += session.complete_run(run, stopping)?;
                if session.finished() {
                    self.finish_transfer(transfer);
                }
            } else {
                index += 1;
                let connection = self.connections.get_mut(&id).ok_or_else(invalid_completion)?;
                let before = connection.deadline();
                connection.drive(stopping, Some(completion), &mut self.pool)?;
                self.deadlines.update(id, before, connection.deadline());
                if connection.finished() {
                    self.retire(id);
                }
            }
        }
        let yield_now = self.control.wake_pending.load(Ordering::Acquire)
            || self.stopping()
            || self.control.wake_failed.load(Ordering::Acquire);
        Ok(Batch { count, yield_now })
    }

    fn finish_closed(&mut self) {
        let closed: Vec<_> = self
            .connections
            .iter()
            .filter_map(|(&id, connection)| connection.finished().then_some(id))
            .collect();
        for id in closed {
            self.retire(id);
        }
        let closed: Vec<_> = self
            .transfers
            .iter()
            .filter_map(|(&id, session)| session.finished().then_some(id))
            .collect();
        for id in closed {
            self.finish_transfer(id);
        }
    }

    fn finish_transfer(&mut self, id: usize) {
        let session = self.transfers.remove(&id).unwrap();
        for socket in session.ids() {
            self.transfer_sockets.remove(&socket);
        }
        session.finish(&mut self.queue, &mut self.pool);
    }
}
