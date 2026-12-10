//! Business TCP transport contracts. The concrete backend is selected at service startup.

use std::{fmt::Debug, future::Future, io, net::SocketAddr};

use ::tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::ToSocketAddrs,
};
use hyper_util::client::legacy::connect::Connection;

use crate::{config::runtime::IoOptimizeConfig, relay::TransferStats};

#[cfg(windows)]
mod rio;
mod tokio;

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

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync + Debug + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn peer_addr(&self) -> io::Result<SocketAddr>;

    fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            if buf.is_empty() {
                return Ok(0);
            }
            self.read(buf).await
        }
    }

    /// Send a portion of the buffer and flush it. Cancellation during flush may leave accepted bytes in flight.
    fn send(&mut self, buf: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        async move {
            if buf.is_empty() {
                return Ok(0);
            }
            let count = self.write(buf).await?;
            self.flush().await?;
            Ok(count)
        }
    }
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
