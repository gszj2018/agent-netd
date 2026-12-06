//! Direct TCP connector. DNS is requested only after the session's ACL decision.

use std::{io, net::SocketAddr};

use tokio::net::TcpStream;

use crate::destination::{Destination, Host};

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Direct,
}

pub async fn connect(target: &Destination) -> io::Result<TcpStream> {
    match &target.host {
        Host::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, target.port.get())).await,
        Host::Domain(name) => TcpStream::connect((name.as_str(), target.port.get())).await,
    }
}
