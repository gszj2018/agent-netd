use std::{io::Seek, sync::Arc, time::Duration};

use tokio::{
    net::{TcpListener, TcpStream, ToSocketAddrs},
    time::timeout,
};

use crate::{
    config::load_config,
    unit_test_kit::support::{ProtocolIo, sample_config, sample_policy, write_config_file},
};

use super::*;

#[test]
fn mapped_tcp_peer_uses_ipv4_source_constraints() {
    let peer = "[::ffff:127.0.0.1]:4000".parse().unwrap();
    for ip in ["127.0.0.1", "0.0.0.0"] {
        let request = Endpoint {
            host: Host::Ip(ip.parse().unwrap()),
            port: 1234,
        };
        assert_eq!(client_source(peer, &request), Some("127.0.0.1:1234".parse().unwrap()));
    }
    for ip in ["127.0.0.2", "::", "::1"] {
        let request = Endpoint {
            host: Host::Ip(ip.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
    }
}

#[test]
fn client_source_uses_tcp_peer_and_requires_matching_family() {
    for (peer, unspecified, other) in [
        ("127.0.0.1:4000", "0.0.0.0", "127.0.0.2"),
        ("[::1]:4000", "::", "2001:db8::1"),
    ] {
        let peer: SocketAddr = peer.parse().unwrap();
        for ip in [peer.ip(), unspecified.parse().unwrap()] {
            let request = Endpoint {
                host: Host::Ip(ip),
                port: 1234,
            };
            assert_eq!(client_source(peer, &request), Some(SocketAddr::new(peer.ip(), 1234)));
        }
        let request = Endpoint {
            host: Host::Ip(other.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
        let request = Endpoint {
            host: Host::Ip(if peer.is_ipv4() { "::" } else { "0.0.0.0" }.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
        let request = Endpoint {
            host: Host::Domain(crate::destination::DomainName::parse("localhost").unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
    }
}

fn mixed_routes(upstream: SocketAddr) -> Arc<RuntimeConfig> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut main = sample_config();
    main["policy"]["file"] = root.join("policy.yaml").to_str().unwrap().into();
    let mut policy = sample_policy();
    policy["udp"]["enabled"] = true.into();
    policy["acl"]["default"] = "allow".into();
    policy["upstream"]["socks"] = upstream.to_string().into();
    policy["upstream"]["exclude"] = yaml_serde::from_str("[{cidr: 127.0.0.1}]").unwrap();
    write_config_file(&root.join("config.yaml"), &yaml_serde::to_string(&main).unwrap());
    write_config_file(&root.join("policy.yaml"), &yaml_serde::to_string(&policy).unwrap());
    load_config(&root.join("config.yaml")).unwrap().into_config().unwrap()
}

fn shared<'a>(socket: &'a UdpSocket, audit: &'a AuditLog) -> Shared<'a> {
    let client = socket.local_addr().unwrap();
    Shared {
        socket,
        source: SocketAddr::new(client.ip(), 0),
        client: OnceLock::new(),
        context: SessionContext {
            session_id: 1,
            generation: 1,
            client,
        },
        audit,
    }
}

async fn close_writer(state: &Shared<'_>, writer: tokio::task::JoinHandle<io::Result<()>>) {
    // A zero-capacity output fails on its first write. Wait for the channel to close before proceeding.
    let bound = state.socket.local_addr().unwrap();
    assert!(state.audit.record(state.context, Event::UdpAssociation { bound }).await);
    assert_eq!(writer.await.unwrap().unwrap_err().kind(), io::ErrorKind::WriteZero);
    assert!(!state.audit.is_available());
}

#[tokio::test]
async fn allowed_datagram_claims_source_even_when_audit_prevents_dispatch() {
    timeout(Duration::from_secs(5), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = mixed_routes(upstream.local_addr().unwrap());
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let (audit, writer) = AuditLog::start(io::Cursor::new([]));
        close_writer(&shared(&relay, &audit), writer).await;
        for enabled in [true, false] {
            let session = audit.for_session(enabled);
            for (endpoint, route) in [("127.0.0.1:53", Route::Direct), ("example.test:53", Route::Upstream)] {
                let state = shared(&relay, &session);
                let (direct, mut direct_rx) = mpsc::channel(PATH_QUEUE_CAPACITY);
                let (upstream, mut upstream_rx) = mpsc::channel(PATH_QUEUE_CAPACITY);
                let target = Destination::parse_endpoint(endpoint).unwrap();
                let packet = framing::encode(&target, b"probe", 512).unwrap();
                client.send_to(&packet, relay.local_addr().unwrap()).await.unwrap();
                // Both audit operations are immediately ready. Inspect the queues after dispatch waits for input again.
                relay.peek_from(&mut [0; 512]).await.unwrap();
                tokio::select! {
                    biased;
                    result = dispatch(&state, &config, direct, upstream) => panic!("dispatch ended: {result:?}"),
                    () = std::future::ready(()) => {}
                }
                assert_eq!(state.client.get(), Some(&peer));
                assert!(state.accepts(peer));
                assert!(!state.accepts(relay.local_addr().unwrap()));
                if !enabled {
                    let packet = match route {
                        Route::Direct => direct_rx.try_recv().unwrap(),
                        Route::Upstream => upstream_rx.try_recv().unwrap(),
                    };
                    assert_eq!(packet.target, target);
                    assert_eq!(packet.payload, b"probe");
                }
                assert!(direct_rx.is_empty() && upstream_rx.is_empty());
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn direct_udp_rechecks_audit_after_resolution() {
    // The audit writer occupies the only blocking worker, so localhost resolution cannot finish until it exits.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        timeout(Duration::from_secs(5), async {
            let addr = tokio::net::lookup_host(("localhost", 0)).await.unwrap().next().unwrap();
            assert!(addr.ip().is_loopback());
            let target = UdpSocket::bind(addr).await.unwrap();
            let packet = Datagram {
                id: 1,
                target: Destination::parse_endpoint(&format!("localhost:{}", target.local_addr().unwrap().port()))
                    .unwrap(),
                payload: b"probe".to_vec(),
            };
            let (audit, writer) = AuditLog::start(io::Cursor::new([]));
            let state = shared(&target, &audit);
            let (mut ipv4, mut ipv6) = (None, None);
            tokio::join!(
                biased;
                send_direct(&state, &packet, &mut ipv4, &mut ipv6),
                close_writer(&state, writer),
            );
            assert!(
                ipv4.is_some() || ipv6.is_some(),
                "resolution did not reach socket preparation"
            );
            assert!(
                timeout(Duration::from_millis(100), target.recv_from(&mut [0; 32]))
                    .await
                    .is_err()
            );
        })
        .await
        .expect("UDP resolution deadline");
    });
}

async fn drain_audit(
    mut file: std::fs::File,
    writer: tokio::task::JoinHandle<io::Result<()>>,
) -> Vec<serde_json::Value> {
    writer.await.unwrap().unwrap();
    file.rewind().unwrap();
    serde_json::Deserializer::from_reader(file)
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

#[tokio::test]
async fn oversized_direct_response_is_dropped_without_retiring_the_path() {
    timeout(Duration::from_secs(5), async {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let file = tempfile::tempfile().unwrap();
        let (audit, writer) = AuditLog::start(file.try_clone().unwrap());
        let state = shared(&relay, &audit);
        state.client.set(peer).unwrap();
        // A legal IPv4 payload exceeds the downstream limit by one byte after adding the ten-byte header.
        let source = "127.0.0.1:53".parse().unwrap();
        let large = vec![0; 65_498];
        assert!(direct_response(&state, Ok((large.len(), source)), &large).await);
        let invalid_source = SocketAddr::new(source.ip(), 0);
        assert!(direct_response(&state, Ok((2, invalid_source)), b"no").await);
        assert!(direct_response(&state, Ok((2, source)), b"ok").await);
        let mut bytes = [0; 32];
        let (n, sender) = client.recv_from(&mut bytes).await.unwrap();
        assert_eq!(sender, relay.local_addr().unwrap());
        let (target, payload) = framing::decode(&bytes[..n]).unwrap();
        assert_eq!(target, Destination::parse_endpoint("127.0.0.1:53").unwrap());
        assert_eq!(payload, b"ok");
        assert!(!direct_response(&state, Err(io::ErrorKind::ConnectionReset.into()), &[]).await);
        drop(audit);
        let records = drain_audit(file, writer).await;
        let expected = [
            ("invalid_request", 0),
            ("invalid_request", 0),
            ("completed", 2),
            ("io_error", 0),
        ];
        assert_eq!(records.len(), expected.len());
        for (record, (result, bytes)) in records.iter().zip(expected) {
            assert_eq!(record["direction"], "response");
            assert_eq!(record["route"], "direct");
            assert_eq!(record["result"], result);
            assert_eq!(record["bytes"], bytes);
        }
        assert!(records[0]["target"].is_object());
        assert!(records[1]["target"].is_null());
    })
    .await
    .expect("UDP response deadline");
}

#[tokio::test]
async fn upstream_control_eof_preempts_send_and_retires_the_path() {
    timeout(Duration::from_secs(5), async {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = remote.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(relay).await.unwrap();
        // The control read returns EOF synchronously, independent of TCP readiness or task scheduling.
        let mut path = outbound_udp::UpstreamAssociation {
            control: ProtocolIo::new(&[], 1),
            socket,
            relay,
        };
        // With the ten-byte header this fits an IPv6 datagram but exceeds the IPv4 relay limit by one byte.
        let oversized = Datagram {
            id: 6,
            target: Destination::parse_endpoint("192.0.2.1:53").unwrap(),
            payload: vec![0; 65_498],
        };
        let packet = Datagram {
            id: 7,
            target: Destination::parse_endpoint("example.test:53").unwrap(),
            payload: b"probe".to_vec(),
        };
        let file = tempfile::tempfile().unwrap();
        let (audit, writer) = AuditLog::start(file.try_clone().unwrap());
        let state = shared(&remote, &audit);
        assert!(send_upstream(&state, &oversized, &mut path).await);
        assert!(!send_upstream(&state, &packet, &mut path).await);
        drop(audit);
        let records = drain_audit(file, writer).await;
        let expected = [(oversized.id, "invalid_request"), (packet.id, "connect_failed")];
        assert_eq!(records.len(), expected.len());
        for (record, (id, result)) in records.iter().zip(expected) {
            assert_eq!(record["request_id"], id);
            assert_eq!(record["direction"], "request");
            assert_eq!(record["route"], "upstream");
            assert_eq!(record["result"], result);
            assert_eq!(record["bytes"], 0);
        }
        assert!(
            timeout(Duration::from_millis(100), remote.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
    })
    .await
    .expect("UDP control deadline");
}

#[derive(Clone)]
struct NoConnect;

impl Connector for NoConnect {
    type Stream = TcpStream;

    async fn connect<A: ToSocketAddrs + Send>(&self, _: A) -> io::Result<TcpStream> {
        panic!("attempted to establish an upstream association after audit failure");
    }
}

#[tokio::test]
async fn audit_failure_stops_queued_and_established_udp_paths() {
    timeout(Duration::from_secs(5), async {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = target.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = mixed_routes(address);
        let (control, peer) = tokio::join!(TcpStream::connect(address), listener.accept());
        let _peer = peer.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(relay).await.unwrap();
        let mut path = outbound_udp::UpstreamAssociation {
            control: control.unwrap(),
            socket,
            relay,
        };
        let packet = Datagram {
            id: 1,
            target: Destination::new(Host::Ip(relay.ip()), relay.port()).unwrap(),
            payload: b"probe".to_vec(),
        };
        let (audit, writer) = AuditLog::start(io::Cursor::new([]));
        let state = shared(&target, &audit);
        let (tx, rx) = mpsc::channel(PATH_QUEUE_CAPACITY);
        tx.try_send(Datagram {
            id: 2,
            target: Destination::parse_endpoint("example.test:53").unwrap(),
            payload: vec![1],
        })
        .unwrap();
        drop(tx);
        close_writer(&state, writer).await;
        run_upstream(&state, &config, &NoConnect, rx).await;
        let mut ipv4 = None;
        let mut ipv6 = None;
        send_direct(&state, &packet, &mut ipv4, &mut ipv6).await;
        assert!(ipv4.is_none() && ipv6.is_none());

        // The same sockets must work for an exempt session but not for an audited one.
        let disabled = audit.for_session(false);
        let exempt = shared(&target, &disabled);
        let mut buffer = [0; 512];
        send_direct(&exempt, &packet, &mut ipv4, &mut ipv6).await;
        let n = target.recv_from(&mut buffer).await.unwrap().0;
        assert_eq!(&buffer[..n], b"probe");
        assert!(send_upstream(&exempt, &packet, &mut path).await);
        let n = target.recv_from(&mut buffer).await.unwrap().0;
        assert_eq!(
            framing::decode(&buffer[..n]).unwrap(),
            (packet.target.clone(), b"probe".as_slice())
        );
        send_direct(&state, &packet, &mut ipv4, &mut ipv6).await;
        assert!(send_upstream(&state, &packet, &mut path).await);
        assert!(
            timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}
