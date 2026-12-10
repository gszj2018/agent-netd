//! Transparent TCP relay and platform-specific I/O selection.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional},
    net::TcpStream,
};

use crate::config::runtime::IoOptimizeConfig;

#[cfg(target_os = "linux")]
mod splice;
pub(crate) mod udp;

#[cfg(test)]
#[path = "../unit_tests/relay/mod_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    TransparentTcp,
    ProviderHttps,
}

#[derive(Default, Debug, serde::Serialize)]
pub struct TransferStats {
    pub client_to_target: u64,
    pub target_to_client: u64,
}

pub async fn transfer_tcp(
    client: &mut TcpStream,
    target: &mut TcpStream,
    stats: &mut TransferStats,
    optimize_io: &IoOptimizeConfig,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if optimize_io.enabled {
        return splice::transfer(client, target, stats, optimize_io.splice.pipe_size as usize).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = optimize_io;
    transfer(client, target, stats).await
}

/// Count bytes actually written, including partial progress before an error or cancellation.
struct Metered<'a, S> {
    stream: &'a mut S,
    written: &'a mut u64,
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<'_, S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<'_, S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            *self.written = self.written.saturating_add(n as u64);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

pub async fn transfer<A, B>(client: &mut A, target: &mut B, stats: &mut TransferStats) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut client = Metered {
        stream: client,
        written: &mut stats.target_to_client,
    };
    let mut target = Metered {
        stream: target,
        written: &mut stats.client_to_target,
    };
    copy_bidirectional(&mut client, &mut target).await.map(|_| ())
}
