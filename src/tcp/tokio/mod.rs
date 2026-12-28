//! Tokio TCP transport with optional Linux splice forwarding.

use std::{
    future::pending,
    io::{self, IoSlice},
    net::SocketAddr,
};

use ::tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::{TcpListener, TcpStream, ToSocketAddrs},
};

use crate::{
    config::{platform, runtime::IoOptimizeConfig},
    relay::{self, TransferStats},
};

use self::{macros::tokio_protocol, tls::TokioTls};
use super::{Connector, Listener, ProtocolWrite, Service, Session, Stream, TransferError, protocol};

mod macros;
#[cfg(target_os = "linux")]
mod splice;
mod tls;

#[cfg(test)]
#[path = "../../unit_tests/tcp/tokio/mod_tests.rs"]
mod tests;

#[derive(Clone, Copy)]
enum Relay {
    Buffered(usize),
    #[cfg(target_os = "linux")]
    Splice(usize),
}

pub struct TokioService(Relay);

impl Service for TokioService {
    type Stream = TcpStream;
    type Listener = TcpListener;
    type Session = TokioSession;

    async fn start(config: &IoOptimizeConfig, _max_connections: u32) -> io::Result<Self> {
        let buffer_size =
            platform::buffer_size(config).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))? as usize;
        #[cfg(target_os = "linux")]
        if config.enabled {
            return Ok(Self(Relay::Splice(buffer_size)));
        }
        Ok(Self(Relay::Buffered(buffer_size)))
    }

    async fn bind(&self, address: SocketAddr) -> io::Result<Self::Listener> {
        TcpListener::bind(address).await
    }

    fn session(&self) -> Self::Session {
        TokioSession {
            connector: TokioConnector,
            relay: self.0,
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
        let (stream, peer) = TcpListener::accept(self).await?;
        stream.set_nodelay(true)?;
        Ok((stream, peer))
    }
}

async fn receive<T>(
    reader: &mut (impl AsyncRead + Unpin),
    length: usize,
    exact: bool,
    decode: impl FnOnce(&[u8]) -> T,
) -> io::Result<T> {
    protocol::check_length(length)?;
    let mut field = [0; protocol::MAX_FIELD];
    let mut filled = 0;
    while filled < length {
        let count = match reader.read(&mut field[filled..length]).await {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        filled += count;
        if !exact {
            break;
        }
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(decode(&field[..filled]))
}

async fn send_buffered(
    writer: &mut impl ProtocolWrite,
    length: usize,
    encode: impl FnOnce(&mut [u8]) -> io::Result<usize>,
) -> io::Result<()> {
    protocol::check_length(length)?;
    let mut field = [0; protocol::MAX_FIELD];
    let bytes = &mut field[..length];
    protocol::encode_field(bytes, encode)?;
    writer.send_segments(&mut [IoSlice::new(bytes)]).await
}

tokio_protocol!(TcpStream);

impl Stream for TcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        TcpStream::local_addr(self)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        TcpStream::peer_addr(self)
    }

    fn abort(self) {
        drop(self);
    }
}

#[derive(Clone)]
pub struct TokioConnector;

impl Connector for TokioConnector {
    type Stream = TcpStream;

    async fn connect<A: ToSocketAddrs + Send>(&self, address: A) -> io::Result<Self::Stream> {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

pub struct TokioSession {
    connector: TokioConnector,
    relay: Relay,
}

impl Session for TokioSession {
    type Stream = TcpStream;
    type Connector = TokioConnector;
    type Tls = TokioTls;

    fn connector(&self) -> &Self::Connector {
        &self.connector
    }

    fn track_downstream(&mut self, _stream: &Self::Stream) {}

    async fn transfer(
        &mut self,
        mut client: Self::Stream,
        mut target: Self::Stream,
        stats: &mut TransferStats,
    ) -> Result<(), TransferError> {
        match self.relay {
            Relay::Buffered(size) => relay::transfer(&mut client, &mut target, stats, size).await,
            #[cfg(target_os = "linux")]
            Relay::Splice(size) => splice::transfer(&client, &target, stats, size).await,
        }
        .map_err(TransferError::General)
    }

    async fn finish(&mut self, _stats: &mut TransferStats) -> io::Result<()> {
        Ok(())
    }
}
