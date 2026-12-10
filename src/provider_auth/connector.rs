//! HTTPS Client transport bound to a single authorized destination.

use std::{
    future::Future,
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
use tower_service::Service;

use crate::{
    config::runtime::RuntimeConfig,
    destination::Destination,
    outbound::{self, SelectedRoute},
    tcp::Connector,
};

use super::{body::ProxyBody, executor::SessionExecutor, http::matches_authority};

pub(super) type HttpsClient<C> = Client<HttpsConnector<TargetConnector<C>>, ProxyBody>;

#[derive(Clone)]
pub(super) struct TargetConnector<C: Connector> {
    target: Destination,
    route: SelectedRoute,
    tcp: C,
}

impl<C: Connector> Service<Uri> for TargetConnector<C> {
    type Response = TokioIo<C::Stream>;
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
            let connected = outbound::connect(&this.target, &this.route, &this.tcp)
                .await
                .map_err(|_| io::Error::other("Provider connection failed"))?;
            Ok(TokioIo::new(connected.stream))
        })
    }
}

pub(super) fn client<C: Connector>(
    config: &RuntimeConfig,
    target: Destination,
    route: SelectedRoute,
    executor: SessionExecutor,
    tcp: C,
) -> HttpsClient<C> {
    let tls = config
        .static_config
        .provider_tls
        .upstream_client
        .as_ref()
        .expect("prepared Provider TLS configuration");
    // Share TLS resumption state, but construct a separate HTTP connection pool.
    let tls = (**tls).clone();
    let limits = &config.static_config.limits;
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .enable_http2()
        .wrap_connector(TargetConnector { target, route, tcp });
    Client::builder(executor)
        .pool_timer(TokioTimer::new())
        .retry_canceled_requests(false)
        .http1_max_buf_size((limits.max_http_header_bytes as usize).max(8192))
        .http2_max_header_list_size(limits.max_http_header_bytes)
        .build(connector)
}
