//! Local management RPC over a bidirectional byte stream.

use std::{net::SocketAddr, path::PathBuf};

use tokio::io::{AsyncRead, AsyncWrite};

pub(super) mod client;
mod protocol;
pub(super) mod server;
#[cfg(target_os = "linux")]
mod systemd;
pub(super) mod transport;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RpcEndpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    NamedPipe(String),
    Systemd,
}

pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
