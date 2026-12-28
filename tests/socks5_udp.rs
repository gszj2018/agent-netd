use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use agent_netd::{
    audit::{AuditLog, SessionContext},
    config::{load_config, runtime::RuntimeConfig},
    socks5::serve,
    tcp::{Listener, Service},
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Notify, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use yaml_serde::Value as Yaml;

#[cfg(windows)]
use agent_netd::tcp::RioService as TestService;
#[cfg(not(windows))]
use agent_netd::tcp::TokioService as TestService;
use support::config::{path_value, sample_config, sample_policy, set_io_optimizations, yaml_text};

mod support;

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

struct Fixture<S: Service> {
    listener: S::Listener,
    config: Arc<RuntimeConfig>,
    slots: Arc<Semaphore>,
    audit: AuditLog,
    stop: CancellationToken,
    capture: Capture,
    writer: JoinHandle<std::io::Result<()>>,
    next_id: u64,
    tcp_service: S,
}

#[derive(Clone, Default)]
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
    changed: Arc<Notify>,
}

impl Capture {
    fn records(&self) -> Vec<Value> {
        let bytes = self.bytes.lock().unwrap();
        String::from_utf8_lossy(&bytes)
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    async fn wait_for(&self, event: &str, id: u64) -> Value {
        loop {
            if let Some(record) = self
                .records()
                .into_iter()
                .find(|r| r["event"] == event && r["request_id"] == id)
            {
                return record;
            }
            self.changed.notified().await;
        }
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.bytes.lock().unwrap().extend(data);
        self.changed.notify_one();
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<S: Service> Fixture<S> {
    async fn new(listen: &str, customize: impl FnOnce(&mut Yaml, &mut Yaml)) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let config_file = root.join("config.yaml");
        let policy_file = root.join("policy.yaml");
        let mut config = sample_config(&policy_file);
        let mut policy = sample_policy();
        config["limits"]["max_udp_associations"] = 1.into();
        policy["udp"]["enabled"] = true.into();
        policy["acl"]["rules"] =
            yaml_serde::from_str("[{cidr: 127.0.0.1, action: allow}, {cidr: '::1', action: allow}]").unwrap();
        customize(&mut config, &mut policy);
        fs::write(&config_file, yaml_text(&config)).unwrap();
        fs::write(&policy_file, yaml_text(&policy)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&config_file, &policy_file] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let config = load_config(&config_file).unwrap().into_config();
        let tcp_service = S::start(
            &config.static_config.optimize.io,
            config.static_config.limits.max_connections,
        )
        .await
        .unwrap();
        let listener = tcp_service.bind(listen.parse().unwrap()).await.unwrap();
        let capture = Capture::default();
        let (audit, writer) = AuditLog::start(capture.clone());
        Self {
            listener,
            slots: Arc::new(Semaphore::new(
                config.static_config.limits.max_udp_associations as usize,
            )),
            config,
            audit,
            stop: CancellationToken::new(),
            capture,
            writer,
            next_id: 0,
            tcp_service,
        }
    }

    async fn session(&mut self) -> (TcpStream, JoinHandle<()>) {
        let client = TcpStream::connect(self.listener.local_addr().unwrap()).await.unwrap();
        self.accept_session(client).await
    }

    async fn accept_session(&mut self, client: TcpStream) -> (TcpStream, JoinHandle<()>) {
        let (stream, peer) = self.listener.accept().await.unwrap();
        self.next_id += 1;
        let context = SessionContext {
            session_id: self.next_id,
            client: peer,
            generation: self.config.generation,
        };
        let task = tokio::spawn(serve(
            stream,
            context,
            self.config.clone(),
            self.audit.for_session(self.config.static_config.logging.access.enabled),
            self.stop.clone(),
            self.slots.clone(),
            self.tcp_service.session(),
        ));
        (client, task)
    }

    async fn finish(self) -> Vec<Value> {
        drop(self.listener);
        self.tcp_service.shutdown().await.unwrap();
        drop(self.audit);
        self.writer.await.unwrap().unwrap();
        {
            let bytes = self.capture.bytes.lock().unwrap();
            assert!(bytes.is_empty() || bytes.ends_with(b"\n"));
        }
        self.capture.records()
    }
}

fn address_bytes(address: SocketAddr) -> Vec<u8> {
    let mut data = match address {
        SocketAddr::V4(address) => [&[1][..], &address.ip().octets()].concat(),
        SocketAddr::V6(address) => [&[4][..], &address.ip().octets()].concat(),
    };
    data.extend(address.port().to_be_bytes());
    data
}

fn datagram(address: SocketAddr, payload: &[u8]) -> Vec<u8> {
    [&[0, 0, 0][..], &address_bytes(address), payload].concat()
}

fn text_address(text: &str, port: u16) -> Vec<u8> {
    [&[3, text.len() as u8][..], text.as_bytes(), &port.to_be_bytes()].concat()
}

fn domain_datagram(name: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    [&[0, 0, 0][..], &text_address(name, port), payload].concat()
}

async fn request(client: &mut TcpStream, address: &[u8]) -> (u8, SocketAddr) {
    client.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 0x0500);
    client.write_all(&[&[5, 3, 0][..], address].concat()).await.unwrap();
    let mut header = [0; 4];
    client.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 5);
    assert_eq!(header[2], 0);
    let ip = match header[3] {
        1 => {
            let mut bytes = [0; 4];
            client.read_exact(&mut bytes).await.unwrap();
            Ipv4Addr::from(bytes).into()
        }
        4 => {
            let mut bytes = [0; 16];
            client.read_exact(&mut bytes).await.unwrap();
            std::net::Ipv6Addr::from(bytes).into()
        }
        code => panic!("unexpected UDP bound address type {code}"),
    };
    (header[1], SocketAddr::new(ip, client.read_u16().await.unwrap()))
}

async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0; 65535];
    let (length, source) = socket.recv_from(&mut buffer).await.unwrap();
    buffer.truncate(length);
    (buffer, source)
}

async fn quiet(socket: &UdpSocket) {
    assert!(timeout(QUIET, receive(socket)).await.is_err());
}

async fn direct_round_trip(client: &UdpSocket, relay: SocketAddr, target: &UdpSocket, payload: &[u8]) -> SocketAddr {
    client
        .send_to(&datagram(target.local_addr().unwrap(), payload), relay)
        .await
        .unwrap();
    let (data, source) = receive(target).await;
    assert_eq!(data, payload);
    assert_ne!(source, relay);
    target.send_to(b"response", source).await.unwrap();
    let (data, peer) = receive(client).await;
    assert_eq!(peer, relay);
    assert_eq!(data, datagram(target.local_addr().unwrap(), b"response"));
    source
}

#[tokio::test]
async fn direct_udp_source_binding_acl_limits_and_cleanup() {
    timeout(WAIT, async {
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |_, _| {}).await;
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = address_bytes("0.0.0.0:0".parse().unwrap());
        let (mut invalid, invalid_task) = fixture.session().await;
        assert_eq!(
            request(&mut invalid, &address_bytes("127.0.0.2:0".parse().unwrap()))
                .await
                .0,
            2
        );
        invalid_task.await.unwrap();
        let (mut control, task) = fixture.session().await;
        let (code, relay) = request(&mut control, &source).await;
        assert_eq!(code, 0);
        assert_eq!(relay.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(relay.port(), 0);
        let (mut excess, excess_task) = fixture.session().await;
        assert_eq!(request(&mut excess, &source).await.0, 1);
        excess_task.await.unwrap();

        let addr = target.local_addr().unwrap();
        let mut fragment = datagram(addr, b"fragment");
        fragment[2] = 1;
        first.send_to(&fragment, relay).await.unwrap();
        first
            .send_to(&domain_datagram("localhost", addr.port(), b"denied"), relay)
            .await
            .unwrap();
        quiet(&target).await;
        let outbound = direct_round_trip(&second, relay, &target, b"private UDP payload").await;
        first.send_to(&datagram(addr, b"wrong port"), relay).await.unwrap();
        quiet(&target).await;
        // Responses use actual source addresses, even when no request targeted that source.
        let alternate = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        alternate.send_to(b"alternate", outbound).await.unwrap();
        assert_eq!(
            receive(&second).await.0,
            datagram(alternate.local_addr().unwrap(), b"alternate")
        );
        control.shutdown().await.unwrap();
        task.await.unwrap();
        assert_eq!(fixture.slots.available_permits(), 1);
        quiet(&second).await;
        let (mut next, next_task) = fixture.session().await;
        let (code, relay) = request(&mut next, &address_bytes(first.local_addr().unwrap())).await;
        assert_eq!(code, 0);
        second
            .send_to(&datagram(addr, b"wrong declared port"), relay)
            .await
            .unwrap();
        quiet(&target).await;
        direct_round_trip(&first, relay, &target, b"").await;
        fixture.stop.cancel();
        next_task.await.unwrap();
        assert_eq!(fixture.slots.available_permits(), 1);
        let records = fixture.finish().await;
        assert_eq!(records.last().unwrap()["result"], "shutdown");
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_datagram" && r["result"] == "denied")
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_datagram" && r["result"] == "invalid_request")
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "end" && r["result"] == "resource_limit")
        );
        let end = records
            .iter()
            .find(|r| r["event"] == "end" && r["session_id"] == 2)
            .unwrap();
        assert_eq!(end["result"], "completed");
        assert_eq!(end["bytes"]["client_to_target"], b"private UDP payload".len());
        assert_eq!(end["bytes"]["target_to_client"], b"responsealternate".len());
        assert!(!serde_json::to_string(&records).unwrap().contains("private UDP payload"));
    })
    .await
    .unwrap();
}

async fn upstream_handshake(listener: &TcpListener) -> TcpStream {
    let (mut control, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    control
}

#[tokio::test]
async fn udp_control_events_survive_repeated_datagram_activity() {
    async fn check<S: Service>(optimize: bool) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut fixture = Fixture::<S>::new("127.0.0.1:0", |main, policy| {
            set_io_optimizations(main, optimize);
            policy["upstream"]["socks"] = upstream.local_addr().unwrap().to_string().into();
            policy["upstream"]["exclude"] = Yaml::Sequence(Vec::new());
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = address_bytes(client.local_addr().unwrap());
        let remote_addr = remote.local_addr().unwrap();
        let reply = [&[5, 0, 0][..], &address_bytes(remote_addr)].concat();
        let outcomes = ["completed", "invalid_request", "io_error"];
        for outcome in outcomes {
            let (mut control, task) = fixture.session().await;
            let (code, relay) = request(&mut control, &source).await;
            assert_eq!(code, 0);
            let first = datagram(remote_addr, b"first");
            client.send_to(&first, relay).await.unwrap();
            let mut peer = upstream_handshake(&upstream).await;
            peer.write_all(&reply).await.unwrap();
            let (packet, outbound) = receive(&remote).await;
            assert_eq!(packet, first);
            for index in 0..3 {
                let packet = datagram(remote_addr, &[index]);
                client.send_to(&packet, relay).await.unwrap();
                assert_eq!(receive(&remote).await, (packet.clone(), outbound));
                remote.send_to(&packet, outbound).await.unwrap();
                assert_eq!(receive(&client).await, (packet, relay));
            }
            // Wait for the upstream path to retire before ending the downstream association.
            if outcome == "completed" {
                peer.shutdown().await.unwrap();
            } else {
                peer.write_all(&[1]).await.unwrap();
            }
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            // Only the upstream path ended. The next datagram must establish a new one.
            let next = datagram(remote_addr, b"next");
            client.send_to(&next, relay).await.unwrap();
            let mut replacement = upstream_handshake(&upstream).await;
            replacement.write_all(&reply).await.unwrap();
            assert_eq!(receive(&remote).await.0, next);
            match outcome {
                "completed" => control.shutdown().await.unwrap(),
                "invalid_request" => control.write_all(&[1]).await.unwrap(),
                _ => control.set_zero_linger().unwrap(),
            }
            drop(control);
            task.await.unwrap();
            assert_eq!(replacement.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(fixture.slots.available_permits(), 1);
        }
        let records = fixture.finish().await;
        let ends: Vec<_> = records
            .iter()
            .filter(|r| r["event"] == "end")
            .map(|r| r["result"].as_str().unwrap())
            .collect();
        assert_eq!(ends, outcomes);
    }
    timeout(Duration::from_secs(20), async {
        check::<agent_netd::tcp::TokioService>(false).await;
        #[cfg(windows)]
        check::<TestService>(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stalled_upstream_drops_only_the_overflow_and_drains_without_replay() {
    timeout(WAIT, async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |_, policy| {
            policy["acl"]["rules"] =
                yaml_serde::from_str("[{cidr: 127.0.0.1, action: allow}, {domain: localhost, action: allow}]").unwrap();
            policy["upstream"]["socks"] = upstream.local_addr().unwrap().to_string().into();
            policy["upstream"]["exclude"] = yaml_serde::from_str("[{cidr: 127.0.0.1}]").unwrap();
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.session().await;
        let (code, relay) = request(&mut control, &address_bytes(client.local_addr().unwrap())).await;
        assert_eq!(code, 0);
        let packet = |id| domain_datagram("localhost", direct.local_addr().unwrap().port(), &[id]);
        client.send_to(&packet(1), relay).await.unwrap();
        // The first request is out of the queue and cannot finish until we reply to ASSOCIATE.
        let mut peer = upstream_handshake(&upstream).await;
        for id in 2..=10 {
            client.send_to(&packet(id), relay).await.unwrap();
            fixture.capture.wait_for("udp_decision", u64::from(id)).await;
        }
        // Observe the drop before releasing the handshake; sending nine packets alone is not a barrier.
        let overflow = fixture.capture.wait_for("udp_datagram", 10).await;
        assert_eq!(overflow["result"], "resource_limit");
        direct_round_trip(&client, relay, &direct, b"direct").await;
        let reply = [&[5, 0, 0][..], &address_bytes(remote.local_addr().unwrap())].concat();
        peer.write_all(&reply).await.unwrap();
        let mut received = Vec::new();
        for _ in 1..=9 {
            received.push(receive(&remote).await.0);
        }
        received.sort();
        assert_eq!(received, (1..=9).map(packet).collect::<Vec<_>>());
        client.send_to(&packet(12), relay).await.unwrap();
        let (last, outbound) = receive(&remote).await;
        assert_eq!(last, packet(12));
        remote.send_to(&last, outbound).await.unwrap();
        assert_eq!(receive(&client).await, (last, relay));
        control.shutdown().await.unwrap();
        task.await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(fixture.slots.available_permits(), 1);
        let records = fixture.finish().await;
        let sends: Vec<_> = records
            .iter()
            .filter(|r| r["event"] == "udp_datagram" && r["direction"] == "request" && r["route"] == "upstream")
            .collect();
        assert_eq!(sends.len(), 11);
        for id in (1..=10).chain([12]) {
            let entry = sends.iter().find(|r| r["request_id"] == id).unwrap();
            let (result, bytes) = if id == 10 {
                ("resource_limit", 0)
            } else {
                ("completed", 1)
            };
            assert_eq!(entry["result"], result);
            assert_eq!(entry["bytes"], bytes);
        }
        let end = records.last().unwrap();
        assert_eq!(end["event"], "end");
        assert_eq!(end["result"], "completed");
        assert_eq!(end["bytes"]["client_to_target"], 10 + b"direct".len());
        assert_eq!(end["bytes"]["target_to_client"], 1 + b"response".len());
    })
    .await
    .expect("stalled upstream deadline");
}

#[tokio::test]
async fn mixed_udp_routes_validate_upstream_and_do_not_fall_back() {
    timeout(WAIT, async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |_, policy| {
            policy["acl"]["rules"]
                .as_sequence_mut()
                .unwrap()
                .push(yaml_serde::from_str("{domain: localhost, action: allow}").unwrap());
            policy["upstream"]["socks"] = upstream.local_addr().unwrap().to_string().into();
            policy["upstream"]["exclude"] = yaml_serde::from_str("[{cidr: 127.0.0.1}]").unwrap();
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.session().await;
        let source = text_address("::ffff:127.0.0.1", client.local_addr().unwrap().port());
        let (code, relay) = request(&mut control, &source).await;
        assert_eq!(code, 0);
        let port = target.local_addr().unwrap().port();
        client
            .send_to(&domain_datagram("LOCALHOST.", port, b"upstream"), relay)
            .await
            .unwrap();
        let mut peer = upstream_handshake(&upstream).await;
        // No upstream reply yet: the direct path must proceed independently.
        direct_round_trip(&client, relay, &target, b"direct").await;
        let bound = text_address("127.0.0.1", upstream_relay.local_addr().unwrap().port());
        peer.write_all(&[&[5, 0, 0][..], &bound].concat()).await.unwrap();
        let (packet, outbound) = receive(&upstream_relay).await;
        assert_eq!(packet, domain_datagram("localhost", port, b"upstream"));
        assert_ne!(outbound, relay);
        let response = domain_datagram("localhost", port, b"answer");
        // A different UDP sender cannot impersonate the returned relay endpoint.
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        foreign.send_to(&response, outbound).await.unwrap();
        upstream_relay.send_to(&[0, 0, 1], outbound).await.unwrap();
        quiet(&client).await;
        upstream_relay.send_to(&response, outbound).await.unwrap();
        assert_eq!(receive(&client).await, (response, relay));

        // The request uses the IPv6 allow rule. A mapped response keeps its upstream address family.
        client
            .send_to(&domain_datagram("::1", port, b"ip"), relay)
            .await
            .unwrap();
        let ipv6 = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port);
        assert_eq!(receive(&upstream_relay).await, (datagram(ipv6, b"ip"), outbound));
        upstream_relay
            .send_to(&domain_datagram("::ffff:127.0.0.1", port, b"mapped"), outbound)
            .await
            .unwrap();
        let mapped = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), port);
        assert_eq!(receive(&client).await, (datagram(mapped, b"mapped"), relay));
        peer.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        client
            .send_to(&domain_datagram("localhost", port, b"reject"), relay)
            .await
            .unwrap();
        let mut rejected_peer = upstream_handshake(&upstream).await;
        // A success reply with zero relay port is invalid.
        rejected_peer
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        assert_eq!(rejected_peer.read(&mut [0]).await.unwrap(), 0);
        quiet(&target).await;
        direct_round_trip(&client, relay, &target, b"still direct").await;
        client
            .send_to(&domain_datagram("localhost", port, b"unsupported"), relay)
            .await
            .unwrap();
        let mut unsupported = upstream_handshake(&upstream).await;
        unsupported.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(unsupported.read(&mut [0]).await.unwrap(), 0);
        quiet(&target).await;
        client
            .send_to(&domain_datagram("localhost", port, b"again"), relay)
            .await
            .unwrap();
        let mut pending = upstream_handshake(&upstream).await;
        // Downstream EOF cancels an in-progress upstream handshake and releases quota.
        control.shutdown().await.unwrap();
        task.await.unwrap();
        assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(fixture.slots.available_permits(), 1);
        let records = fixture.finish().await;
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_datagram" && r["route"] == "upstream" && r["result"] == "connect_failed")
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_decision" && r["route"] == "direct")
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_decision" && r["route"] == "upstream" && r["target"]["type"] == "domain")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_provider_target_rejected_and_disabled_audit_is_noop() {
    timeout(WAIT, async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |main, policy| {
            // No CA files are loaded for this in-process UDP-only snapshot test.
            let path = std::path::Path::new(main["policy"]["file"].as_str().unwrap())
                .parent()
                .unwrap()
                .to_path_buf();
            main["provider_auth"]["ca"]["cert_file"] = path_value(&path.join("ca.crt"));
            main["provider_auth"]["ca"]["key_file"] = path_value(&path.join("ca.key"));
            main["logging"]["access"]["enabled"] = false.into();
            policy["acl"]["rules"]
                .as_sequence_mut()
                .unwrap()
                .push(yaml_serde::from_str("{domain: localhost, action: allow}").unwrap());
            policy["provider_auth"]["targets"]["localhost"] =
                yaml_serde::from_str("auth: {kind: bearer}\nmapping: {}").unwrap();
            policy["upstream"]["socks"] = upstream.local_addr().unwrap().to_string().into();
            policy["upstream"]["exclude"] = yaml_serde::from_str("[{cidr: 127.0.0.1}]").unwrap();
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.session().await;
        let (code, relay) = request(&mut control, &address_bytes(client.local_addr().unwrap())).await;
        assert_eq!(code, 0);
        client
            .send_to(
                &domain_datagram("localhost", target.local_addr().unwrap().port(), b"provider"),
                relay,
            )
            .await
            .unwrap();
        assert!(timeout(QUIET, upstream.accept()).await.is_err());
        quiet(&target).await;
        direct_round_trip(&client, relay, &target, b"ok").await;
        control.shutdown().await.unwrap();
        task.await.unwrap();
        assert!(fixture.finish().await.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_udp_resolves_allowed_domain_and_encodes_actual_ip_response() {
    timeout(WAIT, async {
        let resolved = tokio::net::lookup_host(("localhost", 0)).await.unwrap().next().unwrap();
        assert!(
            resolved.ip().is_loopback(),
            "localhost fixture must resolve to loopback"
        );
        let target = UdpSocket::bind(resolved).await.unwrap();
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |_, policy| {
            policy["acl"]["rules"]
                .as_sequence_mut()
                .unwrap()
                .push(yaml_serde::from_str("{domain: localhost, action: allow}").unwrap());
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.session().await;
        let (code, relay) = request(&mut control, &address_bytes(client.local_addr().unwrap())).await;
        assert_eq!(code, 0);
        let address = target.local_addr().unwrap();
        client
            .send_to(&domain_datagram("LOCALHOST.", address.port(), b"domain"), relay)
            .await
            .unwrap();
        let (data, source) = receive(&target).await;
        assert_eq!(data, b"domain");
        target.send_to(b"response", source).await.unwrap();
        assert_eq!(receive(&client).await, (datagram(address, b"response"), relay));
        control.shutdown().await.unwrap();
        task.await.unwrap();
        let records = fixture.finish().await;
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_decision" && r["target"]["type"] == "domain" && r["route"] == "direct")
        );
    })
    .await
    .unwrap();
}

async fn mapped_udp_round_trip(client: &UdpSocket, relay: SocketAddr, target: &UdpSocket) {
    let address = target.local_addr().unwrap();
    let mapped = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), address.port());
    client.send_to(&datagram(mapped, b"mapped"), relay).await.unwrap();
    let (data, source) = receive(target).await;
    assert_eq!(data, b"mapped");
    assert!(source.is_ipv4());
    target.send_to(b"response", source).await.unwrap();
    assert_eq!(receive(client).await, (datagram(address, b"response"), relay));
}

#[tokio::test]
async fn mapped_udp_destination_uses_ipv4_policy() {
    timeout(WAIT, async {
        let mut fixture = Fixture::<TestService>::new("127.0.0.1:0", |_, policy| {
            policy["acl"]["default"] = "deny".into();
            policy["acl"]["rules"] =
                yaml_serde::from_str("[{cidr: '::ffff:127.0.0.1', action: deny}, {cidr: 127.0.0.1, action: allow}]")
                    .unwrap();
        })
        .await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.session().await;
        let source = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), client.local_addr().unwrap().port());
        let (code, relay) = request(&mut control, &address_bytes(source)).await;
        assert_eq!(code, 0);
        assert!(relay.is_ipv4());
        let port = target.local_addr().unwrap().port();
        client
            .send_to(&domain_datagram("::1", port, b"denied"), relay)
            .await
            .unwrap();
        client
            .send_to(&domain_datagram("::ffff:127.0.0.1", port, b"text"), relay)
            .await
            .unwrap();
        assert_eq!(receive(&target).await.0, b"text");
        mapped_udp_round_trip(&client, relay, &target).await;
        control.shutdown().await.unwrap();
        task.await.unwrap();
        let records = fixture.finish().await;
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_datagram" && r["target"]["type"] == "ipv6" && r["result"] == "denied")
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_decision" && r["target"]["type"] == "ipv4" && r["route"] == "direct")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dual_stack_listener_accepts_ipv4_udp_associations_when_supported() {
    timeout(WAIT, async {
        // Probe the actual listener, preserving the platform's default V6ONLY setting.
        let Ok(probe) = TcpListener::bind("[::]:0").await else {
            eprintln!("IPv6 listener not available");
            return;
        };
        drop(probe);
        let mut fixture = Fixture::<TestService>::new("[::]:0", |_, _| {}).await;
        let address = SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            fixture.listener.local_addr().unwrap().port(),
        );
        let control = match TcpStream::connect(address).await {
            Ok(control) => control,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                eprintln!("Listener does not accept IPv4 connections: {error}");
                fixture.finish().await;
                return;
            }
            Err(error) => panic!("IPv4 loopback connect failed: {error}"),
        };
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut control, task) = fixture.accept_session(control).await;
        let (code, relay) = request(&mut control, &address_bytes("0.0.0.0:0".parse().unwrap())).await;
        assert_eq!(code, 0);
        assert_eq!(relay.ip(), Ipv4Addr::LOCALHOST);
        mapped_udp_round_trip(&client, relay, &target).await;
        control.shutdown().await.unwrap();
        task.await.unwrap();
        fixture.finish().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_udp_association_and_direct_path_when_supported() {
    // Explicitly gate on availability of IPv6 loopback TCP and UDP sockets.
    let (Ok(client), Ok(target), Ok(_listener)) = (
        UdpSocket::bind("[::1]:0").await,
        UdpSocket::bind("[::1]:0").await,
        TcpListener::bind("[::1]:0").await,
    ) else {
        eprintln!("IPv6 loopback not available");
        return;
    };
    timeout(WAIT, async {
        let mut fixture = Fixture::<TestService>::new("[::1]:0", |_, _| {}).await;
        let (mut control, task) = fixture.session().await;
        let (code, relay) = request(&mut control, &address_bytes("[::]:0".parse().unwrap())).await;
        assert_eq!(code, 0);
        assert_eq!(relay.ip(), std::net::Ipv6Addr::LOCALHOST);
        direct_round_trip(&client, relay, &target, b"ipv6").await;
        control.shutdown().await.unwrap();
        task.await.unwrap();
        fixture.finish().await;
    })
    .await
    .unwrap();
}
