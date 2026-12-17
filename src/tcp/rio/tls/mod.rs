//! Downstream unbuffered TLS over RIO TCP.

use std::sync::Arc;

use rustls::ServerConfig;

use crate::tcp::{
    TransferError,
    tls::{
        Backend,
        unbuffered::{self, TlsStream},
    },
};

use self::slots::RioBuffers;
use super::stream::RioStream;

pub(super) mod slots;
pub(super) mod traffic;

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/tls/mod_tests.rs"]
mod tests;

pub enum RioTls {}

impl Backend for RioTls {
    type Stream = RioStream;
    type Downstream<'a> = TlsStream<'a, RioBuffers<'a>>;

    async fn prepare(stream: &mut Self::Stream) -> Result<(), TransferError> {
        stream.io.prepare_tls(&stream.lease).await
    }

    async fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> Result<(Self::Downstream<'_>, bool), TransferError> {
        let tls = unbuffered::accept(RioBuffers::new(stream).await?, config).await?;
        let h2 = tls.h2;
        tracing::debug!(h2, "TLS established over RIO");
        Ok((tls, h2))
    }
}
