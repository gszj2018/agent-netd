//! Cancellation-safe async listener and stream facades. Native registrations and sockets stay worker-local.

use std::{
    fmt,
    io::{self, IoSlice},
    net::SocketAddr,
    sync::Arc,
};

use crate::tcp::{ProtocolRead, ProtocolWrite};

use super::control::{Client, CloseRequest, Command, Lease, Pending, Scope};

mod state;

pub(super) use state::{IoState, Prefix, TlsRequest};

pub struct RioListener {
    lease: Lease,
    client: Client,
    local: SocketAddr,
    active: Option<Pending<RioStream>>,
}

impl RioListener {
    pub(super) fn new(lease: Lease, client: Client, local: SocketAddr) -> Self {
        Self {
            lease,
            client,
            local,
            active: None,
        }
    }

    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub(super) async fn accept(&mut self) -> io::Result<(RioStream, SocketAddr)> {
        if self.active.is_none() {
            let pending = self
                .client
                .request(|result| Command::Accept {
                    listener: self.lease.id,
                    client: self.client.clone(),
                    result,
                })
                .await?;
            self.active = Some(pending);
        }
        // Keep the same operation on the listener across select cancellation.
        let result = self.active.as_mut().unwrap().wait().await;
        self.active = None;
        result.map(|stream| {
            let peer = stream.peer_addr();
            (stream.delivered(), peer)
        })
    }
}

pub struct RioStream {
    pub(super) lease: Lease,
    scope: Scope,
    delivered: bool,
    local: SocketAddr,
    peer: SocketAddr,
    pub(super) io: Arc<IoState>,
}

impl RioStream {
    pub(super) fn new(lease: Lease, scope: Scope, local: SocketAddr, peer: SocketAddr, io: Arc<IoState>) -> Self {
        Self {
            lease,
            scope,
            delivered: false,
            local,
            peer,
            io,
        }
    }

    pub(super) fn delivered(mut self) -> Self {
        self.delivered = true;
        self
    }

    pub(super) fn release(&self) {
        if self.delivered && !self.scope.closing() {
            self.lease.request_close(CloseRequest::Drain);
        }
    }

    pub(super) fn scope(&self) -> Scope {
        self.scope.clone()
    }
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub(super) fn peer_addr(&self) -> SocketAddr {
        self.peer
    }
}

impl Drop for RioStream {
    fn drop(&mut self) {
        self.release();
    }
}

impl ProtocolRead for RioStream {
    async fn receive<T: Send>(&mut self, limit: usize, decode: impl FnOnce(&[u8]) -> T + Send) -> io::Result<T> {
        self.io.receive(limit, false, &self.lease.control, decode).await
    }

    async fn receive_exact<T: Send>(&mut self, length: usize, decode: impl FnOnce(&[u8]) -> T + Send) -> io::Result<T> {
        self.io.receive(length, true, &self.lease.control, decode).await
    }
}

impl ProtocolWrite for RioStream {
    async fn send_encoded(
        &mut self,
        length: usize,
        encode: impl FnOnce(&mut [u8]) -> io::Result<usize> + Send,
    ) -> io::Result<()> {
        self.io.encode(length, &self.lease.control, encode).await
    }

    async fn send_segments(&mut self, segments: &mut [IoSlice<'_>]) -> io::Result<()> {
        self.io.send_segments(segments, &self.lease.control).await
    }
}

impl fmt::Debug for RioStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RioStream")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}
