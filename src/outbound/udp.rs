//! UDP destination resolution and independent upstream association establishment.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::net::{UdpSocket, lookup_host};

use crate::{
    config::secrets::UpstreamAuth,
    destination::{Destination, Endpoint, Host},
    tcp::{Connector, Stream},
};

use super::{ConnectError, connect_tcp, upstream};

#[cfg(test)]
#[path = "../unit_tests/outbound/udp_tests.rs"]
mod tests;

pub(crate) async fn resolve(target: &Destination) -> io::Result<SocketAddr> {
    match &target.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, target.port.get())),
        Host::Domain(name) => lookup_host((name.as_str(), target.port.get()))
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no UDP destination address")),
    }
}

pub(crate) async fn bind(ipv4: bool) -> io::Result<UdpSocket> {
    let ip = if ipv4 {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    UdpSocket::bind(SocketAddr::new(ip, 0)).await
}

pub(crate) struct UpstreamAssociation<S: Stream> {
    pub(crate) control: S,
    pub(crate) socket: UdpSocket,
    pub(crate) relay: SocketAddr,
}

pub(crate) async fn associate<C: Connector>(
    server: &Destination,
    auth: Option<&UpstreamAuth>,
    connector: &C,
) -> Result<UpstreamAssociation<C::Stream>, ConnectError> {
    let mut control = connect_tcp(server, connector).await?;
    // The UDP socket depends on the returned relay's address family. Advertise an unknown source.
    let source = Endpoint::from(SocketAddr::new(
        if control.local_addr()?.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    ));
    let bound = upstream::associate(&mut control, &source, auth).await?;
    let target = Destination::new(bound.host, bound.port)
        .map_err(|_| ConnectError::Protocol("invalid upstream UDP relay port"))?;
    let relay = resolve(&target).await?;
    let ip = relay.ip().to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Err(ConnectError::Protocol("invalid upstream UDP relay address"));
    }
    let socket = bind(relay.is_ipv4()).await?;
    // A connected UDP socket restricts receive traffic to this relay's IP and port.
    socket.connect(relay).await?;
    Ok(UpstreamAssociation { control, socket, relay })
}
