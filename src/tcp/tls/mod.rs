//! Downstream TLS for HTTPS sessions. Ordinary TCP streams do not need these capabilities.

use std::{io, sync::Arc};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};

use super::Stream;

#[cfg(any(windows, test))]
pub(super) mod unbuffered;

pub trait Backend {
    type Stream: Stream;
    type Downstream<'a>: AsyncRead + AsyncWrite + Send + Unpin + 'a;

    /// Reserve downstream resources before CONNECT succeeds. Leave protocol writes available for the reply.
    /// Report resource exhaustion as `OutOfMemory`; do not start the TLS handshake here.
    fn prepare(_stream: &mut Self::Stream) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }

    /// Called once after successful preparation and a flushed CONNECT reply.
    fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> impl Future<Output = io::Result<(Self::Downstream<'_>, bool)>> + Send;
}
