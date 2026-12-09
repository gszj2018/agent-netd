//! Platform-specific listener ownership and stream connection.

use std::io;

use tokio::net::{TcpListener, TcpStream};

use super::{RpcEndpoint, Stream};
use crate::error::Result;

#[cfg(windows)]
mod pipe;
#[cfg(unix)]
mod unix;

pub(crate) enum PreparedEndpoint {
    Explicit(RpcEndpoint),
    #[cfg(target_os = "linux")]
    ActivatedTcp(std::net::TcpListener),
    #[cfg(target_os = "linux")]
    ActivatedUnix(std::os::unix::net::UnixListener),
}

pub(crate) fn prepare(endpoint: Option<RpcEndpoint>) -> Result<Option<PreparedEndpoint>> {
    #[cfg(target_os = "linux")]
    if let Some(activated) = super::systemd::prepare(matches!(endpoint, Some(RpcEndpoint::Systemd)))? {
        return Ok(Some(activated));
    }
    Ok(endpoint.map(PreparedEndpoint::Explicit))
}

pub(crate) struct Listener(ListenerKind);

enum ListenerKind {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(unix::Listener),
    #[cfg(windows)]
    Pipe(pipe::Listener),
}

impl Listener {
    pub(crate) async fn bind(endpoint: PreparedEndpoint) -> io::Result<Self> {
        match endpoint {
            PreparedEndpoint::Explicit(RpcEndpoint::Tcp(address)) => {
                TcpListener::bind(address).await.map(ListenerKind::Tcp)
            }
            #[cfg(unix)]
            PreparedEndpoint::Explicit(RpcEndpoint::Unix(path)) => unix::Listener::bind(path).map(ListenerKind::Unix),
            #[cfg(windows)]
            PreparedEndpoint::Explicit(RpcEndpoint::NamedPipe(name)) => {
                pipe::Listener::bind(name).map(ListenerKind::Pipe)
            }
            #[cfg(target_os = "linux")]
            PreparedEndpoint::ActivatedTcp(listener) => TcpListener::from_std(listener).map(ListenerKind::Tcp),
            #[cfg(target_os = "linux")]
            PreparedEndpoint::ActivatedUnix(listener) => unix::Listener::activated(listener).map(ListenerKind::Unix),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RPC endpoint is not supported",
            )),
        }
        .map(Self)
    }

    pub(crate) async fn accept(&mut self) -> io::Result<Box<dyn Stream>> {
        match &mut self.0 {
            ListenerKind::Tcp(listener) => Ok(Box::new(listener.accept().await?.0)),
            #[cfg(unix)]
            ListenerKind::Unix(listener) => Ok(Box::new(listener.accept().await?)),
            #[cfg(windows)]
            ListenerKind::Pipe(listener) => Ok(Box::new(listener.accept().await?)),
        }
    }
}

pub(super) async fn connect(endpoint: RpcEndpoint) -> io::Result<Box<dyn Stream>> {
    match endpoint {
        RpcEndpoint::Tcp(address) => Ok(Box::new(TcpStream::connect(address).await?)),
        #[cfg(unix)]
        RpcEndpoint::Unix(path) => Ok(Box::new(tokio::net::UnixStream::connect(path).await?)),
        #[cfg(windows)]
        RpcEndpoint::NamedPipe(name) => Ok(Box::new(
            tokio::net::windows::named_pipe::ClientOptions::new().open(name)?,
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "RPC endpoint is not supported",
        )),
    }
}
