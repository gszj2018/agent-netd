//! Downstream TLS over Tokio TCP.

use std::sync::Arc;

use ::tokio::net::TcpStream;
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::tcp::{TransferError, tls::Backend};

pub enum TokioTls {}

impl Backend for TokioTls {
    type Stream = TcpStream;
    type Downstream<'a> = tokio_rustls::server::TlsStream<&'a mut Self::Stream>;

    async fn accept(
        stream: &mut Self::Stream,
        config: Arc<ServerConfig>,
    ) -> Result<(Self::Downstream<'_>, bool), TransferError> {
        let tls = TlsAcceptor::from(config).accept(stream).await?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        tracing::debug!(h2, "TLS established over Tokio");
        Ok((tls, h2))
    }
}
