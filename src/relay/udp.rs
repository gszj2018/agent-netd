//! UDP association lifetime and isolated direct/upstream paths.

use std::{
    future::pending,
    io,
    net::SocketAddr,
    sync::{Mutex, OnceLock},
};

use tokio::{net::UdpSocket, sync::mpsc};

use crate::{
    audit::{AuditLog, Event, Outcome, SessionContext, Target, UdpDirection},
    config::runtime::RuntimeConfig,
    destination::{Destination, Endpoint, Host, SocketAddrExt},
    outbound::{self, Route, udp as outbound_udp},
    socks5::udp as framing,
    tcp::{Connector, ProtocolRead, Stream},
};

use super::TransferStats;

#[cfg(test)]
#[path = "../unit_tests/relay/udp_tests.rs"]
mod tests;

// A stalled path cannot block the other path or accumulate an unbounded queue.
const PATH_QUEUE_CAPACITY: usize = 8;

pub(crate) struct Association {
    socket: UdpSocket,
    source: SocketAddr,
}

/// The command's canonicalized address describes the client's source, not an ACL destination.
pub(crate) fn client_source(peer: SocketAddr, request: &Endpoint) -> Option<SocketAddr> {
    let Host::Ip(ip) = request.host else {
        return None;
    };
    let peer = peer.into_canonical();
    if ip.is_ipv4() != peer.is_ipv4() || (!ip.is_unspecified() && ip != peer.ip()) {
        return None;
    }
    let mut source = peer;
    source.set_port(request.port);
    Some(source)
}

impl Association {
    pub(crate) async fn bind(local: SocketAddr, source: SocketAddr) -> io::Result<Self> {
        let mut local = local.into_canonical();
        local.set_port(0);
        if local.ip().is_unspecified() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no usable UDP client relay address",
            ));
        }
        let socket = UdpSocket::bind(local).await?;
        Ok(Self { socket, source })
    }

    pub(crate) fn bound(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn run<C: Connector>(
        &self,
        control: &mut C::Stream,
        connector: &C,
        config: &RuntimeConfig,
        context: SessionContext,
        audit: &AuditLog,
        stats: &mut TransferStats,
    ) -> Outcome {
        let shared = Shared {
            socket: &self.socket,
            source: self.source,
            client: OnceLock::new(),
            context,
            audit,
            stats: Mutex::new(stats),
        };
        let (direct_tx, direct_rx) = mpsc::channel(PATH_QUEUE_CAPACITY);
        let (upstream_tx, upstream_rx) = mpsc::channel(PATH_QUEUE_CAPACITY);
        // These futures are owned by this association, not detached tasks. Dropping
        // them on control EOF or service cancellation closes all path resources.
        tokio::select! {
            biased;
            result = control.receive_byte() => match result {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Outcome::Completed,
                Err(error) => { shared.diagnose_io("udp_control", &error); Outcome::IoError }
                Ok(_) => Outcome::InvalidRequest,
            },
            outcome = dispatch(&shared, config, direct_tx, upstream_tx) => outcome,
            () = run_direct(&shared, direct_rx) => Outcome::IoError,
            () = run_upstream(&shared, config, connector, upstream_rx) => Outcome::IoError,
        }
    }
}

struct Shared<'a> {
    socket: &'a UdpSocket,
    source: SocketAddr,
    client: OnceLock<SocketAddr>,
    context: SessionContext,
    audit: &'a AuditLog,
    stats: Mutex<&'a mut TransferStats>,
}

impl Shared<'_> {
    fn accepts(&self, peer: SocketAddr) -> bool {
        let source = self.client.get().copied().unwrap_or(self.source);
        source.ip() == peer.ip()
            && (source.port() == 0 || source.port() == peer.port())
            && peer.port() != 0
            && match (source, peer) {
                (SocketAddr::V6(source), SocketAddr::V6(peer)) => source.scope_id() == peer.scope_id(),
                _ => true,
            }
    }

    fn diagnose_io(&self, stage: &'static str, error: &io::Error) {
        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, stage, kind = ?error.kind(), "UDP association I/O failed");
    }

    async fn record(
        &self,
        request_id: Option<u64>,
        direction: UdpDirection,
        target: Option<&Destination>,
        route: Option<Route>,
        result: Outcome,
        bytes: usize,
    ) {
        self.audit
            .record(
                self.context,
                Event::UdpDatagram {
                    request_id,
                    direction,
                    target: target.map(|target| Target::new(&target.host, target.port.get())),
                    route,
                    result,
                    bytes,
                },
            )
            .await;
    }

    fn count(&self, direction: UdpDirection, bytes: usize) {
        let mut stats = self.stats.lock().expect("UDP stats mutex poisoned");
        let counter = match direction {
            UdpDirection::Request => &mut stats.client_to_target,
            UdpDirection::Response => &mut stats.target_to_client,
        };
        *counter = counter.saturating_add(bytes as u64);
    }

    async fn respond(&self, target: &Destination, payload: &[u8], route: Route) {
        let Some(&client) = self.client.get() else {
            return;
        };
        let Some(packet) = framing::encode(target, payload, framing::max_payload(client)) else {
            self.record(
                None,
                UdpDirection::Response,
                Some(target),
                Some(route),
                Outcome::InvalidRequest,
                0,
            )
            .await;
            return;
        };
        let (result, bytes) = match self.socket.send_to(&packet, client).await {
            Ok(n) if n == packet.len() => {
                self.count(UdpDirection::Response, payload.len());
                (Outcome::Completed, payload.len())
            }
            Ok(_) => (Outcome::IoError, 0),
            Err(error) => {
                self.diagnose_io("udp_response", &error);
                (Outcome::IoError, 0)
            }
        };
        self.record(None, UdpDirection::Response, Some(target), Some(route), result, bytes)
            .await;
    }
}

struct Datagram {
    id: u64,
    target: Destination,
    payload: Vec<u8>,
}

impl Datagram {
    async fn record(&self, shared: &Shared<'_>, route: Route, result: Outcome, bytes: usize) {
        shared
            .record(
                Some(self.id),
                UdpDirection::Request,
                Some(&self.target),
                Some(route),
                result,
                bytes,
            )
            .await;
    }
}

async fn dispatch(
    shared: &Shared<'_>,
    config: &RuntimeConfig,
    direct: mpsc::Sender<Datagram>,
    upstream: mpsc::Sender<Datagram>,
) -> Outcome {
    let mut buffer = vec![0; framing::RECEIVE_CAPACITY];
    let mut request_id = 0u64;
    loop {
        let (length, peer) = match shared.socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(error) => {
                shared.diagnose_io("udp_client_receive", &error);
                return Outcome::IoError;
            }
        };
        let Some(id) = request_id.checked_add(1) else {
            return Outcome::ResourceLimit;
        };
        request_id = id;
        let Some((mut target, payload)) = shared
            .accepts(peer)
            .then(|| framing::decode(&buffer[..length]))
            .flatten()
        else {
            shared
                .record(Some(id), UdpDirection::Request, None, None, Outcome::InvalidRequest, 0)
                .await;
            continue;
        };
        target.host = target.host.into_canonical();
        let acl = config.acl.decide(&target.host);
        let provider = matches!(&target.host, Host::Domain(name) if config.provider_auth.target(name).is_some());
        let route = (acl.allowed && !provider).then(|| outbound::select_route(&config.upstream, &target.host).kind());
        let logged = shared
            .audit
            .record(
                shared.context,
                Event::UdpDecision {
                    request_id: id,
                    target: Target::new(&target.host, target.port.get()),
                    acl,
                    route,
                },
            )
            .await;
        let Some(route) = route else {
            shared
                .record(
                    Some(id),
                    UdpDirection::Request,
                    Some(&target),
                    None,
                    if acl.allowed {
                        Outcome::UnsupportedCommand
                    } else {
                        Outcome::Denied
                    },
                    0,
                )
                .await;
            continue;
        };
        // Only a valid, allowed datagram can claim an unspecified client port.
        let _ = shared.client.set(peer);
        let packet = Datagram {
            id,
            target,
            payload: payload.to_vec(),
        };
        if !logged || !shared.audit.is_available() {
            packet.record(shared, route, Outcome::AuditUnavailable, 0).await;
            continue;
        }
        let queue = match route {
            Route::Direct => &direct,
            Route::Upstream => &upstream,
        };
        if let Err(error) = queue.try_send(packet) {
            let result = match &error {
                mpsc::error::TrySendError::Full(_) => Outcome::ResourceLimit,
                mpsc::error::TrySendError::Closed(_) => Outcome::IoError,
            };
            error.into_inner().record(shared, route, result, 0).await;
        }
    }
}

async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => pending().await,
    }
}

async fn run_direct(shared: &Shared<'_>, mut requests: mpsc::Receiver<Datagram>) {
    let mut ipv4 = None;
    let mut ipv6 = None;
    let mut v4_buffer = vec![0; framing::RECEIVE_CAPACITY];
    let mut v6_buffer = vec![0; framing::RECEIVE_CAPACITY];
    loop {
        tokio::select! {
            packet = requests.recv() => {
                let Some(packet) = packet else { return; };
                send_direct(shared, &packet, &mut ipv4, &mut ipv6).await;
            },
            result = receive(ipv4.as_ref(), &mut v4_buffer) => {
                if !direct_response(shared, result, &v4_buffer).await { ipv4 = None; }
            },
            result = receive(ipv6.as_ref(), &mut v6_buffer) => {
                if !direct_response(shared, result, &v6_buffer).await { ipv6 = None; }
            },
        }
    }
}

async fn send_direct(
    shared: &Shared<'_>,
    packet: &Datagram,
    ipv4: &mut Option<UdpSocket>,
    ipv6: &mut Option<UdpSocket>,
) {
    if !shared.audit.is_available() {
        packet.record(shared, Route::Direct, Outcome::AuditUnavailable, 0).await;
        return;
    }
    let result = async {
        let target = outbound_udp::resolve(&packet.target).await?;
        let slot = if target.is_ipv4() { ipv4 } else { ipv6 };
        if slot.is_none() {
            *slot = Some(outbound_udp::bind(target.is_ipv4()).await?);
        }
        Ok::<_, io::Error>((slot.as_ref().expect("direct UDP socket initialized"), target))
    }
    .await;
    let result = match result {
        Ok((socket, target)) => {
            if !shared.audit.is_available() {
                packet.record(shared, Route::Direct, Outcome::AuditUnavailable, 0).await;
                return;
            }
            socket.send_to(&packet.payload, target).await
        }
        Err(error) => Err(error),
    };
    record_send(shared, packet, Route::Direct, result, packet.payload.len()).await;
}

async fn direct_response(shared: &Shared<'_>, result: io::Result<(usize, SocketAddr)>, buffer: &[u8]) -> bool {
    match result {
        Ok((length, source)) => {
            if let Ok(target) = Destination::new(Host::Ip(source.ip()), source.port()) {
                shared.respond(&target, &buffer[..length], Route::Direct).await;
            } else {
                shared
                    .record(
                        None,
                        UdpDirection::Response,
                        None,
                        Some(Route::Direct),
                        Outcome::InvalidRequest,
                        0,
                    )
                    .await;
            }
            true
        }
        Err(error) => {
            shared.diagnose_io("udp_direct_receive", &error);
            shared
                .record(
                    None,
                    UdpDirection::Response,
                    None,
                    Some(Route::Direct),
                    Outcome::IoError,
                    0,
                )
                .await;
            false
        }
    }
}

async fn run_upstream(
    shared: &Shared<'_>,
    config: &RuntimeConfig,
    connector: &impl Connector,
    mut requests: mpsc::Receiver<Datagram>,
) {
    let mut buffer = vec![0; framing::RECEIVE_CAPACITY];
    loop {
        let Some(first) = requests.recv().await else {
            return;
        };
        if !shared.audit.is_available() {
            first
                .record(shared, Route::Upstream, Outcome::AuditUnavailable, 0)
                .await;
            continue;
        }
        let Some(server) = config.upstream.socks.as_ref() else {
            first.record(shared, Route::Upstream, Outcome::ConnectFailed, 0).await;
            continue;
        };
        let mut path = match outbound_udp::associate(server, config.upstream.auth.as_deref(), connector).await {
            Ok(path) => path,
            Err(error) => {
                match &error {
                    outbound::ConnectError::Io(error) => shared.diagnose_io("udp_upstream_associate", error),
                    error => {
                        tracing::debug!(session_id = shared.context.session_id, generation = shared.context.generation, result = ?error, "Upstream UDP association failed")
                    }
                }
                first.record(shared, Route::Upstream, Outcome::ConnectFailed, 0).await;
                continue;
            }
        };
        if !send_upstream(shared, &first, &mut path).await {
            continue;
        }
        loop {
            tokio::select! {
                biased;
                _ = path.control.receive_byte() => {
                    tracing::debug!(session_id = shared.context.session_id, generation = shared.context.generation, "Upstream UDP control connection ended");
                    break;
                },
                result = path.socket.recv(&mut buffer) => match result {
                    Ok(length) => match framing::decode(&buffer[..length]) {
                        Some((target, payload)) => shared.respond(&target, payload, Route::Upstream).await,
                        None => shared.record(None, UdpDirection::Response, None, Some(Route::Upstream), Outcome::InvalidRequest, 0).await,
                    },
                    Err(error) => {
                        shared.diagnose_io("udp_upstream_receive", &error);
                        shared.record(None, UdpDirection::Response, None, Some(Route::Upstream), Outcome::IoError, 0).await;
                        break;
                    }
                },
                packet = requests.recv() => {
                    let Some(packet) = packet else { return; };
                    if !send_upstream(shared, &packet, &mut path).await { break; }
                },
            }
        }
    }
}

async fn send_upstream(
    shared: &Shared<'_>,
    packet: &Datagram,
    path: &mut outbound_udp::UpstreamAssociation<impl Stream>,
) -> bool {
    if !shared.audit.is_available() {
        packet
            .record(shared, Route::Upstream, Outcome::AuditUnavailable, 0)
            .await;
        return true;
    }
    let Some(encoded) = framing::encode(&packet.target, &packet.payload, framing::max_payload(path.relay)) else {
        packet.record(shared, Route::Upstream, Outcome::InvalidRequest, 0).await;
        return true;
    };
    let result = tokio::select! {
        biased;
        _ = path.control.receive_byte() => {
            packet.record(shared, Route::Upstream, Outcome::ConnectFailed, 0).await;
            return false;
        },
        result = path.socket.send(&encoded) => result,
    };
    let alive = result.is_ok();
    record_send(shared, packet, Route::Upstream, result, encoded.len()).await;
    alive
}

async fn record_send(shared: &Shared<'_>, packet: &Datagram, route: Route, result: io::Result<usize>, expected: usize) {
    let (outcome, bytes) = match result {
        Ok(n) if n == expected => {
            shared.count(UdpDirection::Request, packet.payload.len());
            (Outcome::Completed, packet.payload.len())
        }
        Ok(_) => (Outcome::IoError, 0),
        Err(error) => {
            shared.diagnose_io("udp_send", &error);
            (Outcome::IoError, 0)
        }
    };
    packet.record(shared, route, outcome, bytes).await;
}
