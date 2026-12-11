//! Business TCP transport contracts. The concrete backend is selected at service startup.

use std::{
    fmt::Debug,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use ::tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::ToSocketAddrs,
};
use hyper_util::client::legacy::connect::Connection;

use crate::{config::runtime::IoOptimizeConfig, relay::TransferStats};

#[cfg(windows)]
mod rio;
mod tokio;
pub mod vectored;

#[cfg(test)]
#[path = "../unit_tests/tcp/mod_tests.rs"]
mod tests;

pub use self::tokio::TokioService;
#[cfg(windows)]
pub use rio::RioService;

pub trait Service: Sized + Send + Sync + 'static {
    type Stream: Stream;
    type Listener: Listener<Stream = Self::Stream>;
    type Session: Session<Stream = Self::Stream>;

    /// Initialize this backend. The caller selects the backend before starting the service.
    fn start(config: &IoOptimizeConfig, max_connections: u32) -> impl Future<Output = io::Result<Self>> + Send;
    fn bind(&self, address: SocketAddr) -> impl Future<Output = io::Result<Self::Listener>> + Send;
    fn session(&self) -> Self::Session;
    fn stopped(&mut self) -> impl Future<Output = ()> + Send;
    fn shutdown(self) -> impl Future<Output = io::Result<()>> + Send;
}

pub trait Listener: Send + 'static {
    type Stream: Stream;

    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Cancelling the wait must not lose an accepted connection.
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;
}

/// Scatter reads supplement Tokio's scalar `AsyncRead` contract.
pub trait AsyncReadVectored: AsyncRead {
    /// Read into the buffers in order, returning the total number of bytes read.
    /// Empty buffers are skipped; zero means EOF or no available buffer space.
    /// Returning Pending leaves the buffers unchanged and preserves data for later reads.
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(buf) = bufs.iter_mut().find(|buf| !buf.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let mut buf = ReadBuf::new(buf);
        self.poll_read(cx, &mut buf).map_ok(|()| buf.filled().len())
    }
}

pub trait Stream: AsyncReadVectored + AsyncWrite + Unpin + Send + Sync + Debug + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn peer_addr(&self) -> io::Result<SocketAddr>;
}

pub trait Connector: Clone + Send + Sync + 'static {
    type Stream: Stream + Connection;

    fn connect<A: ToSocketAddrs + Send>(&self, address: A) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

pub trait Session: Send + Sync + 'static {
    type Stream: Stream;
    type Connector: Connector<Stream = Self::Stream>;

    fn connector(&self) -> &Self::Connector;

    /// Associate the accepted stream with this session before creating outbound connections.
    fn track_downstream(&mut self, stream: &Self::Stream);
    fn transfer(
        &mut self,
        client: Self::Stream,
        target: Self::Stream,
        stats: &mut TransferStats,
    ) -> impl Future<Output = io::Result<()>> + Send;
    fn finish(&mut self, stats: &mut TransferStats) -> impl Future<Output = io::Result<()>> + Send;
}
