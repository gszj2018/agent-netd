//! Integration of the native completion worker with the business TCP contracts.

use std::{io, net::SocketAddr};

use tokio::net::ToSocketAddrs;

use crate::{
    config::{platform, runtime::IoOptimizeConfig},
    relay::{self, TransferStats},
    tcp::{Connector, Listener, Service, Session, Stream, TransferError},
};

use self::{
    control::{Client, Scope, Transfer},
    engine::Worker,
    stream::{RioListener, RioStream},
    tls::RioTls,
};

mod control;
mod engine;
mod resources;
mod stream;
mod tls;

#[cfg(test)]
#[path = "../../unit_tests/tcp/rio/mod_tests.rs"]
mod tests;

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct HandoffFailure(io::Error);

impl From<HandoffFailure> for TransferError {
    fn from(error: HandoffFailure) -> Self {
        Self::Handoff(error.0)
    }
}

fn clone_error(error: &io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(error.kind(), error.to_string()),
    }
}

pub struct RioService(Worker);

impl Service for RioService {
    type Stream = RioStream;
    type Listener = RioListener;
    type Session = RioSession;

    async fn start(config: &IoOptimizeConfig, max_connections: u32) -> io::Result<Self> {
        let settings = platform::rio_settings(config, max_connections)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Worker::start(max_connections, settings).await.map(Self)
    }

    async fn bind(&self, address: SocketAddr) -> io::Result<Self::Listener> {
        self.0.client().bind(address).await
    }

    fn session(&self, downstream: &Self::Stream) -> Self::Session {
        RioSession::new(self.0.client(), downstream)
    }

    async fn stopped(&mut self) {
        self.0.stopped().await;
    }

    async fn shutdown(self) -> io::Result<()> {
        self.0.shutdown().await
    }
}

impl Listener for RioListener {
    type Stream = RioStream;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(RioListener::local_addr(self))
    }

    async fn accept(&mut self) -> io::Result<(Self::Stream, SocketAddr)> {
        RioListener::accept(self).await
    }
}

impl Stream for RioStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(RioStream::local_addr(self))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(RioStream::peer_addr(self))
    }

    fn abort(self) {
        self.lease.request_close(control::CloseRequest::Abort);
    }
}

#[derive(Clone)]
pub struct RioConnector {
    client: Client,
    scope: Scope,
}

impl Connector for RioConnector {
    type Stream = RioStream;

    async fn connect<A: ToSocketAddrs + Send>(&self, address: A) -> io::Result<Self::Stream> {
        self.client.connect(&self.scope, address).await
    }
}

pub struct RioSession {
    connector: RioConnector,
    active: Option<Transfer>,
}

impl RioSession {
    fn new(client: Client, downstream: &RioStream) -> Self {
        let scope = downstream.scope();
        assert!(
            client.owns_scope(&scope),
            "downstream belongs to a different TCP service"
        );
        Self {
            connector: RioConnector { client, scope },
            active: None,
        }
    }
}

impl Session for RioSession {
    type Stream = RioStream;
    type Connector = RioConnector;
    type Tls = RioTls;

    fn connector(&self) -> &Self::Connector {
        &self.connector
    }

    async fn transfer(
        &mut self,
        client: Self::Stream,
        target: Self::Stream,
        stats: &mut TransferStats,
    ) -> Result<(), TransferError> {
        let transfer = self
            .active
            .insert(self.connector.client.transfer(client, target).await?);
        let outcome = transfer.wait().await;
        self.active = None;
        *stats = outcome.stats;
        outcome.result
    }

    async fn finish(&mut self, stats: &mut TransferStats) -> io::Result<()> {
        self.connector.scope.close();
        let result = if let Some(mut transfer) = self.active.take() {
            transfer.cancel();
            let outcome = transfer.wait().await;
            *stats = outcome.stats;
            match outcome.result {
                Ok(()) | Err(TransferError::Cancelled) => Ok(()),
                Err(TransferError::General(error)) if relay::is_connection_closed(&error) => Ok(()),
                Err(TransferError::Handoff(error) | TransferError::General(error)) => Err(error),
            }
        } else {
            Ok(())
        };
        self.connector.scope.wait().await;
        result
    }
}

impl Drop for RioSession {
    fn drop(&mut self) {
        self.connector.scope.close();
    }
}
