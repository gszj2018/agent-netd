//! Business TCP transport contracts. Provider HTTPS always uses Tokio for outbound connections.

use std::{fmt::Debug, future::Future, io, net::SocketAddr};

use ::tokio::net::ToSocketAddrs;

use crate::{config::runtime::IoOptimizeConfig, relay::TransferStats};

mod protocol;
#[cfg(windows)]
mod rio;
pub mod tls;
mod tokio;

#[cfg(test)]
#[path = "../unit_tests/tcp/mod_tests.rs"]
mod tests;

pub(crate) use self::tokio::TokioConnector;
pub use self::tokio::TokioService;
pub use protocol::{ProtocolRead, ProtocolWrite};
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

pub trait Stream: ProtocolRead + ProtocolWrite + Send + Sync + Debug + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;
    fn peer_addr(&self) -> io::Result<SocketAddr>;
}

pub trait Connector: Clone + Send + Sync + 'static {
    type Stream: Stream;

    fn connect<A: ToSocketAddrs + Send>(&self, address: A) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

pub trait Session: Send + Sync + 'static {
    type Stream: Stream;
    type Connector: Connector<Stream = Self::Stream>;
    type Tls: tls::Backend<Stream = Self::Stream>;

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
