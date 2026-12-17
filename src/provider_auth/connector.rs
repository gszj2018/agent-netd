//! Per-session Tokio connection pool bound to a single authorized destination.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use hyper::Uri;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioIo, TokioTimer},
};
use tokio::net::TcpStream;
use tower_service::Service;

use crate::{
    config::runtime::RuntimeConfig,
    destination::Destination,
    outbound::{self, SelectedRoute},
    tcp::TokioConnector,
};

use super::{body::ProxyBody, executor::SessionExecutor, http::matches_authority};

pub(super) type HttpsClient = Client<HttpsConnector<TargetConnector>, ProxyBody>;

#[derive(Clone)]
pub(super) struct TargetConnector {
    target: Destination,
    route: SelectedRoute,
}

impl Service<Uri> for TargetConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            // hyper-rustls derives SNI from the URI rebuilt from the authorized CONNECT destination.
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
            let connected = outbound::connect(&this.target, &this.route, &TokioConnector)
                .await
                .map_err(|_| io::Error::other("Provider connection failed"))?;
            Ok(TokioIo::new(connected.stream))
        })
    }
}

pub(super) fn client(
    config: &RuntimeConfig,
    target: Destination,
    route: SelectedRoute,
    executor: SessionExecutor,
) -> HttpsClient {
    let provider_tls = &config.static_config.provider_tls;
    let tls = provider_tls
        .upstream_client
        .as_deref()
        .expect("prepared Provider TLS configuration");
    // Share TLS resumption state, but construct a separate HTTP connection pool.
    let builder = HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_only()
        .enable_http1();
    let target = TargetConnector { target, route };
    let connector = if provider_tls.h2 {
        builder.enable_http2().wrap_connector(target)
    } else {
        builder.wrap_connector(target)
    };
    let limits = &config.static_config.limits;
    Client::builder(executor)
        .pool_timer(TokioTimer::new())
        .retry_canceled_requests(false)
        .http1_max_buf_size((limits.max_http_header_bytes as usize).max(8192))
        .http2_max_header_list_size(limits.max_http_header_bytes)
        .build(connector)
}
