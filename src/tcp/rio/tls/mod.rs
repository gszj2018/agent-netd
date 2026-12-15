//! RIO server and client bindings for unbuffered TLS.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use hyper::Uri;
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::TokioIo,
};
use rustls::{ClientConfig, ServerConfig, client::UnbufferedClientConnection, server::UnbufferedServerConnection};
use tower_service::Service;

use crate::tcp::tls::{
    Backend, Target,
    unbuffered::{self, TlsStream},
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
    type Downstream<'a> = TlsStream<'a, RioBuffers<&'a mut Self::Stream>, UnbufferedServerConnection>;
    type Https<C: Target<Stream = Self::Stream>> = RioHttps<C>;

    async fn accept(stream: &mut Self::Stream, config: Arc<ServerConfig>) -> io::Result<(Self::Downstream<'_>, bool)> {
        let tls = unbuffered::accept(RioBuffers::new(stream)?, config).await?;
        let h2 = tls.h2;
        tracing::debug!(h2, "TLS established over RIO");
        Ok((tls, h2))
    }

    fn https<C: Target<Stream = Self::Stream>>(target: C, config: Arc<ClientConfig>) -> Self::Https<C> {
        RioHttps { target, config }
    }
}

type ClientStream = TlsStream<'static, RioBuffers<RioStream>, UnbufferedClientConnection>;

impl Connection for ClientStream {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.h2 { connected.negotiated_h2() } else { connected }
    }
}

#[derive(Clone)]
pub struct RioHttps<C> {
    target: C,
    config: Arc<ClientConfig>,
}

impl<C: Target<Stream = RioStream>> Service<Uri> for RioHttps<C> {
    type Response = TokioIo<ClientStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let name = this.target.server_name()?;
            let stream = this.target.open(uri).await?;
            let tls = unbuffered::connect(RioBuffers::new(stream)?, this.config, name).await?;
            Ok(TokioIo::new(tls))
        })
    }
}
