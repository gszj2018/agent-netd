//! Integration of the native completion worker with the business TCP contracts.

use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::net::ToSocketAddrs;

use crate::{
    config::{platform, runtime::IoOptimizeConfig},
    relay::{self, TransferStats},
    tcp::{AsyncReadVectored, Connector, Listener, Service, Session, Stream},
};

use self::{
    control::{Client, Scope, Transfer},
    engine::Worker,
    stream::{RioListener, RioStream},
};

mod control;
mod engine;
mod resources;
mod stream;

pub struct RioService(Worker);

impl Service for RioService {
    type Stream = RioStream;
    type Listener = RioListener;
    type Session = RioSession;

    async fn start(config: &IoOptimizeConfig, max_connections: u32) -> io::Result<Self> {
        let (buffer_size, queue_size) = platform::rio_settings(config, max_connections)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        Worker::start(max_connections, buffer_size, queue_size).await.map(Self)
    }

    async fn bind(&self, address: SocketAddr) -> io::Result<Self::Listener> {
        self.0.client().bind(address).await
    }

    fn session(&self) -> Self::Session {
        let client = self.0.client();
        let scope = client.scope();
        RioSession {
            connector: RioConnector { client, scope },
            active: None,
        }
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

impl AsyncReadVectored for RioStream {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        RioStream::poll_read_vectored(&self, cx, bufs)
    }
}

impl Stream for RioStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(RioStream::local_addr(self))
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(RioStream::peer_addr(self))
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

impl Session for RioSession {
    type Stream = RioStream;
    type Connector = RioConnector;

    fn connector(&self) -> &Self::Connector {
        &self.connector
    }

    fn track_downstream(&mut self, stream: &Self::Stream) {
        let scope = stream.scope();
        assert!(
            self.connector.client.owns_scope(&scope),
            "downstream belongs to a different TCP service"
        );
        self.connector.scope = scope;
    }

    async fn transfer(
        &mut self,
        client: Self::Stream,
        target: Self::Stream,
        stats: &mut TransferStats,
    ) -> io::Result<()> {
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
                Err(error) if relay::is_connection_closed(&error) => Ok(()),
                result => result,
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
