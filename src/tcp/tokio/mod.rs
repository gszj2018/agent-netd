//! Tokio TCP transport with optional Linux splice forwarding.

use std::{
    future::pending,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};

use ::tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

use crate::{
    config::runtime::IoOptimizeConfig,
    relay::{self, TransferStats},
};

use super::{AsyncReadVectored, Connector, Listener, Service, Session, Stream};

#[cfg(target_os = "linux")]
mod splice;

pub struct TokioService {
    #[cfg(target_os = "linux")]
    buffer_size: Option<u32>,
}

impl Service for TokioService {
    type Stream = TcpStream;
    type Listener = TcpListener;
    type Session = TokioSession;

    async fn start(config: &IoOptimizeConfig, _max_connections: u32) -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        let _ = config;
        #[cfg(target_os = "linux")]
        let buffer_size = if config.enabled {
            Some(
                crate::config::platform::buffer_size(config)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            )
        } else {
            None
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            buffer_size,
        })
    }

    async fn bind(&self, address: SocketAddr) -> io::Result<Self::Listener> {
        TcpListener::bind(address).await
    }

    fn session(&self) -> Self::Session {
        TokioSession {
            connector: TokioConnector,
            #[cfg(target_os = "linux")]
            buffer_size: self.buffer_size,
        }
    }

    async fn stopped(&mut self) {
        pending().await
    }

    async fn shutdown(self) -> io::Result<()> {
        Ok(())
    }
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        TcpListener::local_addr(self)
    }

    async fn accept(&mut self) -> io::Result<(Self::Stream, SocketAddr)> {
        TcpListener::accept(self).await
    }
}

impl AsyncReadVectored for TcpStream {
    fn poll_read_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        loop {
            ready!(self.poll_read_ready(cx))?;
            match self.try_read_vectored(bufs) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}

impl Stream for TcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        TcpStream::local_addr(self)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        TcpStream::peer_addr(self)
    }
}

#[derive(Clone)]
pub struct TokioConnector;

impl Connector for TokioConnector {
    type Stream = TcpStream;

    async fn connect<A: ToSocketAddrs + Send>(&self, address: A) -> io::Result<Self::Stream> {
        TcpStream::connect(address).await
    }
}

pub struct TokioSession {
    connector: TokioConnector,
    #[cfg(target_os = "linux")]
    buffer_size: Option<u32>,
}

impl Session for TokioSession {
    type Stream = TcpStream;
    type Connector = TokioConnector;

    fn connector(&self) -> &Self::Connector {
        &self.connector
    }

    fn track_downstream(&mut self, _stream: &Self::Stream) {}

    async fn transfer(
        &mut self,
        mut client: Self::Stream,
        mut target: Self::Stream,
        stats: &mut TransferStats,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(buffer_size) = self.buffer_size {
            return splice::transfer(&client, &target, stats, buffer_size as usize).await;
        }
        relay::transfer(&mut client, &mut target, stats).await
    }

    async fn finish(&mut self, _stats: &mut TransferStats) -> io::Result<()> {
        Ok(())
    }
}
