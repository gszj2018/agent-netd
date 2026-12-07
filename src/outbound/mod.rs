//! Outbound routing and TCP connection establishment after the session's ACL decision.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::net::TcpStream;

use crate::{
    config::{runtime::UpstreamConfig, secrets::UpstreamAuth},
    destination::{Destination, Endpoint, Host},
    socks5::reply::Reply,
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

pub fn select_route(config: &UpstreamConfig, host: &Host) -> SelectedRoute {
    match config.socks.as_ref() {
        Some(server) if !config.exclude.matches(host) => SelectedRoute::Upstream {
            server: server.clone(),
            auth: config.auth.clone(),
        },
        _ => SelectedRoute::Direct,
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

pub struct ConnectedTcp {
    pub stream: TcpStream,
    pub bound: Option<Endpoint>,
}

pub async fn connect(target: &Destination, route: &SelectedRoute) -> Result<ConnectedTcp, ConnectError> {
    match route {
        SelectedRoute::Direct => {
            let stream = connect_tcp(target).await?;
            let bound = stream.local_addr().ok().map(Endpoint::from);
            Ok(ConnectedTcp { stream, bound })
        }
        SelectedRoute::Upstream { server, auth } => {
            let mut stream = connect_tcp(server).await?;
            let bound = upstream::connect(&mut stream, target, auth.as_deref()).await?;
            Ok(ConnectedTcp {
                stream,
                bound: Some(bound),
            })
        }
    }
}

async fn connect_tcp(target: &Destination) -> io::Result<TcpStream> {
    match &target.host {
        Host::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, target.port.get())).await,
        Host::Domain(name) => TcpStream::connect((name.as_str(), target.port.get())).await,
    }
}
