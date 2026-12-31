//! Tokio TCP transport with optional Linux splice forwarding.

use std::{
    future::pending,
    io::{self, IoSlice},
    net::SocketAddr,
};

use ::tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::{TcpListener, TcpStream, ToSocketAddrs},
};

use tokio_util::io::write_all_vectored;

use crate::{
    config::{platform, runtime::IoOptimizeConfig},
    relay::{self, TransferStats},
};

use self::{macros::tokio_protocol, tls::TokioTls};
use super::{Connector, Listener, Service, Session, Stream, TransferError, protocol};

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

    fn session(&self, _downstream: &Self::Stream) -> Self::Session {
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

async fn receive_exact<T>(
    reader: &mut (impl AsyncRead + Unpin),
    length: usize,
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
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        filled += count;
    }
    Ok(decode(&field[..filled]))
}

pub struct VectoredEncoder<'data> {
    inline: [u8; protocol::MAX_INLINE],
    insertions: [(usize, &'data [u8]); protocol::MAX_BORROWED],
    fixed: usize,
    borrowed: usize,
}

impl VectoredEncoder<'_> {
    // Borrow the fixed fields only after encoding, interleaving the original external slices.
    fn segments<'a>(&'a self, length: usize, segments: &'a mut [IoSlice<'a>]) -> &'a mut [IoSlice<'a>] {
        let mut count = 0;
        let mut start = 0;
        let mut remaining = length;
        for &(offset, data) in &self.insertions[..self.borrowed] {
            remaining = remaining.checked_sub(data.len()).expect("protocol message too long");
            if start < offset {
                segments[count] = IoSlice::new(&self.inline[start..offset]);
                count += 1;
            }
            segments[count] = IoSlice::new(data);
            count += 1;
            start = offset;
        }
        assert_eq!(remaining, self.fixed, "incorrect protocol message length");
        if start < self.fixed {
            segments[count] = IoSlice::new(&self.inline[start..self.fixed]);
            count += 1;
        }
        &mut segments[..count]
    }
}

impl<'data> protocol::ProtocolEncoder<'data> for VectoredEncoder<'data> {
    fn put_array<const N: usize>(&mut self, value: [u8; N]) {
        self.inline[self.fixed..self.fixed + N].copy_from_slice(&value);
        self.fixed += N;
    }

    fn put_slice(&mut self, value: &'data [u8]) {
        if !value.is_empty() {
            self.insertions[self.borrowed] = (self.fixed, value);
            self.borrowed += 1;
        }
    }
}

async fn send_encoded<'data>(
    writer: &mut (impl AsyncWrite + Unpin),
    length: usize,
    encode: impl FnOnce(&mut VectoredEncoder<'data>),
) -> io::Result<()> {
    protocol::check_message_length(length)?;
    if length == 0 {
        return Ok(());
    }

    let mut out = VectoredEncoder {
        inline: [0; protocol::MAX_INLINE],
        insertions: [(0, &[][..]); protocol::MAX_BORROWED],
        fixed: 0,
        borrowed: 0,
    };
    encode(&mut out);

    let mut segments = [IoSlice::new(&[]); 2 * protocol::MAX_BORROWED + 1];
    write_all_vectored(writer, out.segments(length, &mut segments)).await
}

tokio_protocol!(TcpStream);

impl Stream for TcpStream {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        TcpStream::local_addr(self)
    }

    fn abort(self) {
        drop(self);
    }
}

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
