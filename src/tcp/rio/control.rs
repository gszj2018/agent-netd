//! Command submission, control wakeups and native resource lifetime tracking.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use tokio::{
    net::{ToSocketAddrs, lookup_host},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};

use crate::{relay::TransferStats, tcp::TransferError};

use super::{
    resources::CompletionPort,
    stream::{RioListener, RioStream},
};

#[cfg(test)]
#[path = "../../unit_tests/tcp/rio/control_tests.rs"]
mod tests;

pub(super) struct Control {
    pub(super) port: Arc<CompletionPort>,
    pub(super) wake_pending: AtomicBool,
    pub(super) wake_failed: AtomicBool,
    pub(super) stopping: AtomicBool,
}

impl Control {
    pub(super) fn wake(&self) {
        // Coalesce control packets, independently of the bounded command queue.
        if !self.wake_pending.swap(true, Ordering::AcqRel)
            && let Err(error) = self.port.wake()
        {
            self.wake_failed.store(true, Ordering::Release);
            self.wake_pending.store(false, Ordering::Release);
            tracing::error!(os_error = error.raw_os_error(), "RIO worker wakeup failed");
        }
    }

    pub(super) fn stop(&self) {
        if !self.stopping.swap(true, Ordering::AcqRel) {
            self.wake();
        }
    }
}

struct ScopeState {
    control: Arc<Control>,
    closing: AtomicBool,
    tickets: Mutex<usize>,
    drained: Notify,
}

/// A session owns each operation until retirement or an explicit handoff to worker-managed draining.
#[derive(Clone)]
pub(super) struct Scope(Arc<ScopeState>);

impl Scope {
    fn new(control: Arc<Control>) -> Self {
        Self(Arc::new(ScopeState {
            control,
            closing: AtomicBool::new(false),
            tickets: Mutex::new(0),
            drained: Notify::new(),
        }))
    }

    fn belongs_to(&self, control: &Arc<Control>) -> bool {
        Arc::ptr_eq(control, &self.0.control)
    }

    pub(super) fn ticket(&self) -> io::Result<Ticket> {
        let mut tickets = self.0.tickets.lock().expect("RIO scope mutex poisoned");
        if self.closing() {
            return Err(io::Error::other("RIO TCP session is closing"));
        }
        *tickets = tickets
            .checked_add(1)
            .ok_or_else(|| io::Error::other("RIO session resource count exhausted"))?;
        Ok(Ticket { scope: self.clone() })
    }

    pub(super) fn closing(&self) -> bool {
        self.0.closing.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        // Serialize the close with ticket acquisition. Queued commands retain their tickets.
        let tickets = self.0.tickets.lock().expect("RIO scope mutex poisoned");
        let changed = !self.0.closing.swap(true, Ordering::AcqRel);
        drop(tickets);
        if changed {
            self.0.control.wake();
        }
    }

    pub(super) async fn wait(&self) {
        loop {
            if *self.0.tickets.lock().expect("RIO scope mutex poisoned") == 0 {
                return;
            }
            // There is only one session cleanup waiter. notify_one retains a permit
            // even if the last ticket is released before this await.
            self.0.drained.notified().await;
        }
    }
}

pub(super) struct Ticket {
    pub(super) scope: Scope,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut tickets = self.scope.0.tickets.lock().expect("RIO scope mutex poisoned");
        *tickets -= 1;
        if *tickets == 0 {
            self.scope.0.drained.notify_one();
        }
    }
}

// Increasing priority: an ordinary drop cannot downgrade an explicit abort.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum CloseRequest {
    Open = 0,
    Drain = 1,
    Abort = 2,
}

pub(super) struct CloseSignal(AtomicU8);

impl CloseSignal {
    pub(super) fn get(&self) -> CloseRequest {
        match self.0.load(Ordering::Acquire) {
            0 => CloseRequest::Open,
            1 => CloseRequest::Drain,
            _ => CloseRequest::Abort,
        }
    }
}

pub(super) struct Lease {
    pub(super) id: usize,
    pub(super) close: Arc<CloseSignal>,
    pub(super) control: Arc<Control>,
}

impl Lease {
    pub(super) fn new(id: usize, control: Arc<Control>) -> Self {
        Self {
            id,
            close: Arc::new(CloseSignal(AtomicU8::new(CloseRequest::Open as u8))),
            control,
        }
    }

    pub(super) fn request_close(&self, request: CloseRequest) {
        if self.close.0.fetch_max(request as u8, Ordering::AcqRel) < request as u8 {
            self.control.wake();
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Listeners and setup replies never delivered to a caller have no graceful handoff.
        if self.close.get() == CloseRequest::Open {
            self.request_close(CloseRequest::Abort);
        }
    }
}

pub(super) fn stopped_error() -> io::Error {
    io::Error::other("RIO TCP worker is unavailable")
}

pub(super) type Reply<T> = oneshot::Sender<io::Result<T>>;

pub(super) struct Pending<T> {
    result: oneshot::Receiver<io::Result<T>>,
    control: Arc<Control>,
    finished: bool,
}

impl<T> Pending<T> {
    pub(super) async fn wait(&mut self) -> io::Result<T> {
        let result = (&mut self.result).await.unwrap_or_else(|_| Err(stopped_error()));
        self.finished = true;
        result
    }
}

impl<T> Drop for Pending<T> {
    fn drop(&mut self) {
        if !self.finished {
            // Publish cancellation before waking the worker, including a race with completion.
            self.result.close();
            self.control.wake();
        }
    }
}

pub(super) enum Command {
    Bind {
        address: SocketAddr,
        client: Client,
        result: Reply<RioListener>,
    },
    Accept {
        listener: usize,
        client: Client,
        result: Reply<RioStream>,
    },
    Connect {
        address: SocketAddr,
        client: Client,
        ticket: Ticket,
        permit: OwnedSemaphorePermit,
        result: Reply<RioStream>,
    },
    Transfer {
        streams: [RioStream; 2],
        cancelled: Arc<AtomicBool>,
        result: Reply<TransferResult>,
    },
}

#[derive(Clone)]
pub(super) struct Client {
    pub(super) control: Arc<Control>,
    pub(super) commands: mpsc::Sender<Command>,
    pub(super) connecting: Arc<Semaphore>,
    pub(super) buffer_size: u32,
}

impl Client {
    pub(super) async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> io::Result<Pending<T>> {
        if self.control.stopping.load(Ordering::Acquire) || self.control.wake_failed.load(Ordering::Acquire) {
            return Err(stopped_error());
        }
        let (sender, result) = oneshot::channel();
        let pending = Pending {
            result,
            control: self.control.clone(),
            finished: false,
        };
        self.commands.send(command(sender)).await.map_err(|_| stopped_error())?;
        self.control.wake();
        Ok(pending)
    }

    pub(super) fn scope(&self) -> Scope {
        Scope::new(self.control.clone())
    }

    pub(super) fn owns_scope(&self, scope: &Scope) -> bool {
        scope.belongs_to(&self.control)
    }

    pub(super) async fn bind(&self, address: SocketAddr) -> io::Result<RioListener> {
        self.request(|result| Command::Bind {
            address,
            client: self.clone(),
            result,
        })
        .await?
        .wait()
        .await
    }

    pub(super) async fn connect<A: ToSocketAddrs>(&self, scope: &Scope, address: A) -> io::Result<RioStream> {
        let mut last = None;
        for address in lookup_host(address).await? {
            let stream = self.connect_one(scope, address).await;
            match stream {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            }
            if scope.closing() || self.control.stopping.load(Ordering::Acquire) {
                break;
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "could not resolve to any addresses")))
    }

    async fn connect_one(&self, scope: &Scope, address: SocketAddr) -> io::Result<RioStream> {
        // Bound outstanding native connection setup (including cancelled requests).
        // Established connections do not retain a connection setup permit.
        let permit = self
            .connecting
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| stopped_error())?;
        let ticket = scope.ticket()?;
        self.request(|result| Command::Connect {
            address,
            client: self.clone(),
            ticket,
            permit,
            result,
        })
        .await?
        .wait()
        .await
        .map(RioStream::delivered)
    }

    pub(super) async fn transfer(&self, client: RioStream, target: RioStream) -> Result<Transfer, TransferError> {
        assert!(
            Arc::ptr_eq(&client.lease.control, &self.control) && Arc::ptr_eq(&target.lease.control, &self.control),
            "RIO transfer streams must belong to this TCP service"
        );
        tokio::try_join!(client.io.prepare_handoff(), target.io.prepare_handoff())?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let pending = self
            .request(|result| Command::Transfer {
                streams: [client, target],
                cancelled: cancelled.clone(),
                result,
            })
            .await?;
        Ok(Transfer { pending, cancelled })
    }
}

pub(super) struct TransferResult {
    pub(super) result: Result<(), TransferError>,
    pub(super) stats: TransferStats,
}

pub(super) struct Transfer {
    pending: Pending<TransferResult>,
    cancelled: Arc<AtomicBool>,
}

impl Transfer {
    pub(super) fn cancel(&self) {
        if !self.pending.finished && !self.cancelled.swap(true, Ordering::AcqRel) {
            self.pending.control.wake();
        }
    }

    pub(super) async fn wait(&mut self) -> TransferResult {
        self.pending.wait().await.unwrap_or_else(|error| TransferResult {
            result: Err(TransferError::General(error)),
            stats: TransferStats::default(),
        })
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        self.cancel();
    }
}
