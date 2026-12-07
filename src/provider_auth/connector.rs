//! HTTPS Client transport bound to a single authorized destination.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use hyper::Uri;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{client::legacy::Client, rt::TokioIo};
use tokio::net::TcpStream;
use tower_service::Service;

use crate::{config::runtime::RuntimeConfig, destination::Destination, outbound};

use super::{body::ProxyBody, executor::SessionExecutor, http::matches_authority};

pub(super) type HttpsClient = Client<HttpsConnector<TargetConnector>, ProxyBody>;

#[derive(Clone)]
pub(super) struct TargetConnector {
    target: Destination,
    config: Arc<RuntimeConfig>,
}

impl Service<Uri> for TargetConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            if uri.scheme_str() != Some("https")
                || !uri
                    .authority()
                    .is_some_and(|authority| matches_authority(authority, &this.target))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected Provider destination",
                ));
            }
            let route = outbound::select_route(&this.config.upstream, &this.target.host);
            let connected = outbound::connect(&this.target, route)
                .await
                .map_err(|_| io::Error::other("Provider connection failed"))?;
            Ok(TokioIo::new(connected.stream))
        })
    }
}

pub(super) fn client(config: Arc<RuntimeConfig>, target: Destination, executor: SessionExecutor) -> HttpsClient {
    let tls = config
        .static_config
        .provider_tls
        .upstream_client
        .as_ref()
        .expect("prepared Provider TLS configuration");
    let mut tls = (**tls).clone();
    // Resumption state and HTTP connection pools belong only to this session.
    tls.resumption = rustls::client::Resumption::disabled();
    let limits = &config.static_config.limits;
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .enable_http2()
        .wrap_connector(TargetConnector {
            target,
            config: config.clone(),
        });
    Client::builder(executor)
        .pool_idle_timeout(None)
        .retry_canceled_requests(false)
        .http1_max_buf_size((limits.max_http_header_bytes as usize).max(8192))
        .http2_max_header_list_size(limits.max_http_header_bytes)
        .build(connector)
}
