//! Cancellation-safe async listener and stream facades. Native registrations and sockets stay worker-local.

use std::{
    fmt,
    future::poll_fn,
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use hyper_util::client::legacy::connect::{Connected, Connection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tcp::{ProtocolRead, ProtocolWrite};

use super::control::{Client, Command, Lease, Pending, Scope};

mod state;

pub(super) use state::{IoState, Prefix};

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
            (stream, peer)
        })
    }
}

pub struct RioStream {
    pub(super) lease: Lease,
    scope: Scope,
    local: SocketAddr,
    peer: SocketAddr,
    io: Arc<IoState>,
}

impl RioStream {
    pub(super) fn new(lease: Lease, scope: Scope, local: SocketAddr, peer: SocketAddr, io: Arc<IoState>) -> Self {
        Self {
            lease,
            scope,
            local,
            peer,
            io,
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

    async fn flush_protocol(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.io.poll_flush(cx)).await
    }

    async fn shutdown_protocol(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.io.poll_shutdown(cx, &self.lease.control)).await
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

impl AsyncRead for RioStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.io.poll_read(cx, buf, &self.lease.control)
    }
}

impl AsyncWrite for RioStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.io.poll_write(cx, bytes, &self.lease.control)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.io.poll_write_vectored(cx, bufs, &self.lease.control)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.poll_shutdown(cx, &self.lease.control)
    }
}

impl Connection for RioStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}
