//! Per-session connection pool bound to a single authorized destination.

use std::io;

use hyper::Uri;
use hyper_util::{client::legacy::Client, rt::TokioTimer};
use rustls::pki_types::ServerName;

use crate::{
    config::runtime::RuntimeConfig,
    destination::{Destination, Host},
    outbound::{self, SelectedRoute},
    tcp::{
        Connector, Session,
        tls::{Backend, Target},
    },
};

use super::{body::ProxyBody, executor::SessionExecutor, http::matches_authority};

type HttpsConnector<S> = <<S as Session>::Tls as Backend>::Https<TargetConnector<<S as Session>::Connector>>;
pub(super) type HttpsClient<S> = Client<HttpsConnector<S>, ProxyBody>;

#[derive(Clone)]
pub(super) struct TargetConnector<C: Connector> {
    target: Destination,
    route: SelectedRoute,
    tcp: C,
}

impl<C: Connector> Target for TargetConnector<C> {
    type Stream = C::Stream;

    fn server_name(&self) -> io::Result<ServerName<'static>> {
        let Host::Domain(domain) = &self.target.host else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        ServerName::try_from(domain.as_str().to_owned()).map_err(|_| io::ErrorKind::InvalidInput.into())
    }

    async fn open(self, uri: Uri) -> io::Result<C::Stream> {
        if uri.scheme_str() != Some("https")
            || !uri
                .authority()
                .is_some_and(|authority| matches_authority(authority, &self.target))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected Provider destination",
            ));
        }
        let connected = outbound::connect(&self.target, &self.route, &self.tcp)
            .await
            .map_err(|_| io::Error::other("Provider connection failed"))?;
        Ok(connected.stream)
    }
}

pub(super) fn client<S: Session>(
    config: &RuntimeConfig,
    target: Destination,
    route: SelectedRoute,
    executor: SessionExecutor,
    tcp: S::Connector,
) -> HttpsClient<S> {
    let tls = config
        .static_config
        .provider_tls
        .upstream_client
        .as_ref()
        .expect("prepared Provider TLS configuration");
    // Share TLS resumption state, but construct a separate HTTP connection pool.
    let connector = S::Tls::https(TargetConnector { target, route, tcp }, tls.clone());
    let limits = &config.static_config.limits;
    Client::builder(executor)
        .pool_timer(TokioTimer::new())
        .retry_canceled_requests(false)
        .http1_max_buf_size((limits.max_http_header_bytes as usize).max(8192))
        .http2_max_header_list_size(limits.max_http_header_bytes)
        .build(connector)
}
