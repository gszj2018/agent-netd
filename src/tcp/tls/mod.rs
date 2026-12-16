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

    fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> impl Future<Output = io::Result<(Self::Downstream<'_>, bool)>> + Send;
}
