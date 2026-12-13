//! TLS contracts for HTTPS. Ordinary TCP streams do not need these capabilities.

use std::{io, sync::Arc};

use hyper::Uri;
use hyper_util::client::legacy::connect::Connect;
use rustls::{ClientConfig, ServerConfig, pki_types::ServerName};
use tokio::io::{AsyncRead, AsyncWrite};

use super::Stream;

#[cfg(any(windows, test))]
pub(super) mod unbuffered;

/// The caller owns routing and verifies every URI against the original destination.
pub trait Target: Clone + Send + Sync + 'static {
    type Stream: Stream;

    fn server_name(&self) -> io::Result<ServerName<'static>>;
    fn open(self, uri: Uri) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

pub trait Backend {
    type Stream: Stream;
    type Downstream<'a>: AsyncRead + AsyncWrite + Send + Unpin + 'a;
    type Https<C: Target<Stream = Self::Stream>>: Connect + Clone + Send + Sync + 'static;

    fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> impl Future<Output = io::Result<(Self::Downstream<'_>, bool)>> + Send;
    fn https<C: Target<Stream = Self::Stream>>(target: C, config: Arc<ClientConfig>) -> Self::Https<C>;
}
