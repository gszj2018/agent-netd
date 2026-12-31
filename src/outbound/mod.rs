//! Outbound routing and TCP connection establishment after the session's ACL decision.

use std::{io, net::SocketAddr, sync::Arc};

use crate::{
    config::{runtime::UpstreamConfig, secrets::UpstreamAuth},
    destination::{Destination, Endpoint, Host},
    socks5::reply::Reply,
    tcp::{Connector, Stream},
};

pub(crate) mod udp;
mod upstream;

#[cfg(test)]
#[path = "../unit_tests/outbound/mod_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Direct,
    Upstream,
}

#[derive(Clone)]
pub enum SelectedRoute {
    Direct,
    Upstream {
        server: Destination,
        auth: Option<Arc<UpstreamAuth>>,
    },
}

impl SelectedRoute {
    pub fn kind(&self) -> Route {
        match self {
            Self::Direct => Route::Direct,
            Self::Upstream { .. } => Route::Upstream,
        }
    }
}

fn upstream_for<'a>(config: Option<&'a UpstreamConfig>, host: &Host) -> Option<&'a UpstreamConfig> {
    config.filter(|proxy| !proxy.exclude.matches(host))
}

pub(crate) fn udp_route(config: Option<&UpstreamConfig>, host: &Host) -> Route {
    match upstream_for(config, host) {
        Some(_) => Route::Upstream,
        None => Route::Direct,
    }
}

pub(crate) fn select_route(config: Option<&UpstreamConfig>, host: &Host) -> SelectedRoute {
    match upstream_for(config, host) {
        Some(proxy) => SelectedRoute::Upstream {
            server: proxy.socks.clone(),
            auth: proxy.auth.clone(),
        },
        None => SelectedRoute::Direct,
    }
}

#[derive(Debug)]
pub enum ConnectError {
    Io(io::Error),
    Protocol(&'static str),
    Rejected(Reply),
}

impl ConnectError {
    pub fn reply(&self) -> Reply {
        match self {
            Self::Io(error) => Reply::from_io(error),
            Self::Rejected(reply) => *reply,
            Self::Protocol(_) => Reply::GeneralFailure,
        }
    }
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct ConnectedTcp<S: Stream> {
    pub stream: S,
    pub bound: Option<Endpoint>,
}

pub async fn connect<C: Connector>(
    target: &Destination,
    route: &SelectedRoute,
    connector: &C,
) -> Result<ConnectedTcp<C::Stream>, ConnectError> {
    match route {
        SelectedRoute::Direct => {
            let stream = connect_tcp(target, connector).await?;
            let bound = stream.local_addr().ok().map(Endpoint::from);
            Ok(ConnectedTcp { stream, bound })
        }
        SelectedRoute::Upstream { server, auth } => {
            let mut stream = connect_tcp(server, connector).await?;
            let bound = upstream::connect(&mut stream, target, auth.as_deref()).await?;
            Ok(ConnectedTcp {
                stream,
                bound: Some(bound),
            })
        }
    }
}

async fn connect_tcp<C: Connector>(target: &Destination, connector: &C) -> io::Result<C::Stream> {
    match &target.host {
        Host::Ip(ip) => connector.connect(SocketAddr::new(*ip, target.port.get())).await,
        Host::Domain(name) => connector.connect((name.as_str(), target.port.get())).await,
    }
}
