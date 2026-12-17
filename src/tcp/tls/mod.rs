//! Downstream TLS for HTTPS sessions. Ordinary TCP streams do not need these capabilities.

use std::sync::Arc;

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{Stream, TransferError};

#[cfg(any(windows, test))]
pub(super) mod unbuffered;

pub trait Backend {
    type Stream: Stream;
    type Downstream<'a>: AsyncRead + AsyncWrite + Send + Unpin + 'a;

    /// Complete pending protocol writes and reserve downstream resources before CONNECT succeeds.
    /// Leave protocol writes available for the reply.
    /// Report reservation exhaustion as `General` with `OutOfMemory`; do not start the TLS handshake here.
    fn prepare(_stream: &mut Self::Stream) -> impl Future<Output = Result<(), TransferError>> + Send {
        std::future::ready(Ok(()))
    }

    /// Called once after preparation and acceptance of the CONNECT reply. Complete it before starting TLS.
    fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> impl Future<Output = Result<(Self::Downstream<'_>, bool), TransferError>> + Send;
}
