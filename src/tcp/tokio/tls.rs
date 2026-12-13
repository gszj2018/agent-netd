//! Tokio TLS streams and the HTTPS adapter for a caller-supplied target.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use ::tokio::net::TcpStream;
use hyper::Uri;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, ServerConfig};
use tokio_rustls::TlsAcceptor;
use tower_service::Service;

use crate::tcp::tls::{Backend, Target};

pub enum TokioTls {}

impl Backend for TokioTls {
    type Stream = TcpStream;
    type Downstream<'a> = tokio_rustls::server::TlsStream<&'a mut Self::Stream>;
    type Https<C: Target<Stream = Self::Stream>> = HttpsConnector<TokioTarget<C>>;

    async fn accept(stream: &mut Self::Stream, config: Arc<ServerConfig>) -> io::Result<(Self::Downstream<'_>, bool)> {
        let tls = TlsAcceptor::from(config).accept(stream).await?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        tracing::debug!(h2, "TLS established over Tokio");
        Ok((tls, h2))
    }

    fn https<C: Target<Stream = Self::Stream>>(target: C, config: Arc<ClientConfig>) -> Self::Https<C> {
        HttpsConnectorBuilder::new()
            .with_tls_config((*config).clone())
            .https_only()
            .enable_http1()
            .enable_http2()
            .wrap_connector(TokioTarget(target))
    }
}

#[derive(Clone)]
pub struct TokioTarget<C>(C);

impl<C: Target<Stream = TcpStream>> Service<Uri> for TokioTarget<C> {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let target = self.0.clone();
        Box::pin(async move { target.open(uri).await.map(TokioIo::new) })
    }
}
