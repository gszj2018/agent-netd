use std::{
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use tracing::instrument::WithSubscriber;

use agent_netd::{
    audit::{AuditLog, Event, Outcome, SessionContext},
    config::load_config,
    socks5::serve,
    tcp::{self, Listener, Service},
};

use support::config::{sample_config, sample_policy, set_io_optimizations, yaml_text};

mod support;

async fn connect_reply(upstream: Option<SocketAddr>, request: &[u8]) -> Vec<u8> {
    let mut policy = sample_policy();
    policy["acl"]["default"] = "allow".into();
    policy["upstream"] = yaml_serde::Value::Mapping(Default::default());
    if let Some(address) = upstream {
        policy["upstream"]["socks"] = address.to_string().into();
    }
    let config = load_policy(policy, false);
    let service = tcp::TokioService::start(&config.static_config.optimize.io, 1)
        .await
        .unwrap();
    let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (stream, peer) = Listener::accept(&mut listener).await.unwrap();
    let context = SessionContext {
        session_id: 1,
        generation: config.generation,
        client: peer,
    };
    let (audit, writer) = AuditLog::start(io::sink());
    let tcp = service.session(&stream);
    let session = serve(
        stream,
        context,
        config,
        audit,
        CancellationToken::new(),
        Arc::new(Semaphore::new(0)),
        tcp,
    );
    let exchange = async {
        client.write_all(&[5, 1, 0]).await.unwrap();
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let ((), reply) = tokio::join!(session, exchange);
    service.shutdown().await.unwrap();
    writer.await.unwrap().unwrap();
    reply
}

#[tokio::test]
async fn direct_connect_reports_the_outbound_local_address() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let [high, low] = listener.local_addr().unwrap().port().to_be_bytes();
        let request = [5, 1, 0, 1, 127, 0, 0, 1, high, low];
        let peer = async {
            let (mut stream, source) = listener.accept().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            source
        };
        let (reply, source) = tokio::join!(connect_reply(None, &request), peer);
        let [high, low] = source.port().to_be_bytes();
        assert_eq!(reply, [5, 0, 5, 0, 0, 1, 127, 0, 0, 1, high, low]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn no_auth_upstream_connector_preserves_bound_address_and_buffered_payload() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut request = b"\x05\x01\x00\x03\x09localhost".to_vec();
        request.extend(address.port().to_be_bytes());
        let mut response = vec![5, 0, 0, 4];
        response.extend("2001:db8::42".parse::<std::net::Ipv6Addr>().unwrap().octets());
        response.extend(8080u16.to_be_bytes());
        response.extend(b"hello");
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut received = vec![0; request.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let (reply, ()) = tokio::join!(connect_reply(Some(address), &request), peer);
        assert_eq!(reply, [b"\x05\x00".as_slice(), &response].concat());
    })
    .await
    .unwrap();
}

struct FailAfterFirstWrite(bool);

impl Write for FailAfterFirstWrite {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0 {
            return Err(io::Error::other("simulated audit failure"));
        }
        self.0 = true;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn request(client: &mut TcpStream, target: SocketAddr) -> u8 {
    let mut packet = vec![5, 1, 0, 5, 1, 0];
    match target {
        SocketAddr::V4(target) => {
            packet.push(1);
            packet.extend(target.ip().octets());
        }
        SocketAddr::V6(target) => {
            packet.push(4);
            packet.extend(target.ip().octets());
        }
    }
    packet.extend(target.port().to_be_bytes());
    client.write_all(&packet).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..1], &[5]);
    assert_eq!(reply[3], 1);
    reply[1]
}

fn load_policy(policy: yaml_serde::Value, optimize_io: bool) -> Arc<agent_netd::config::runtime::RuntimeConfig> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config_file = root.join("config.yaml");
    let policy_file = root.join("policy.yaml");
    let mut config = sample_config(&policy_file);
    set_io_optimizations(&mut config, optimize_io);
    fs::write(&config_file, yaml_text(&config)).unwrap();
    fs::write(&policy_file, yaml_text(&policy)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&config_file, &policy_file] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    load_config(&config_file).unwrap().into_config().unwrap()
}

#[tokio::test]
async fn terminal_replies_are_complete_before_control_eof() {
    async fn check<S: Service>(optimize: bool) {
        let mut policy = sample_policy();
        policy["acl"]["default"] = "deny".into();
        policy["acl"]["rules"] = yaml_serde::Value::Sequence(Vec::new());
        policy["udp"]["enabled"] = true.into();
        let config = load_policy(policy, optimize);
        let service = S::start(&config.static_config.optimize.io, 1).await.unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (audit, writer) = AuditLog::start(io::sink());
        let stop = CancellationToken::new();
        let [high, low] = listener.local_addr().unwrap().port().to_be_bytes();
        let cases = [
            (vec![5, 1, 2], vec![5, 255]),
            (vec![5, 1, 0, 5, 1, 0, 9], vec![5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0]),
            (
                vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 0],
                vec![5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
            ),
            (
                vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, high, low],
                vec![5, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
            ),
            (
                vec![5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0],
                vec![5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0],
            ),
        ];
        for (index, (packet, expected)) in cases.into_iter().enumerate() {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            let context = SessionContext {
                session_id: index as u64 + 1,
                generation: config.generation,
                client: peer,
            };
            // Pipeline the request and leave the client write side open until the server closes.
            client.write_all(&packet).await.unwrap();
            let tcp = service.session(&stream);
            serve(
                stream,
                context,
                config.clone(),
                audit.clone(),
                stop.clone(),
                Arc::new(Semaphore::new(0)),
                tcp,
            )
            .await;
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected, "request: {packet:?}");
        }
        drop(listener);
        service.shutdown().await.unwrap();
        drop(audit);
        writer.await.unwrap().unwrap();
    }
    timeout(Duration::from_secs(10), async {
        check::<tcp::TokioService>(false).await;
        #[cfg(windows)]
        check::<tcp::RioService>(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mapped_connect_uses_ipv4_policy_and_upstream_address_type() {
    timeout(Duration::from_secs(5), async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let mapped = SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), address.port());
        for (direct, optimize_io) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut policy = sample_policy();
            policy["acl"]["default"] = "deny".into();
            policy["acl"]["rules"] =
                yaml_serde::from_str("[{cidr: '::ffff:127.0.0.1', action: deny}, {cidr: 127.0.0.1, action: allow}]")
                    .unwrap();
            policy["upstream"]["socks"] = address.to_string().into();
            policy["upstream"]["exclude"] = yaml_serde::from_str(if direct {
                "[{cidr: 127.0.0.1}]"
            } else {
                "[{cidr: '::ffff:127.0.0.1'}]"
            })
            .unwrap();
            let config = load_policy(policy, optimize_io);
            #[cfg(windows)]
            if optimize_io {
                check_mapped_connect::<tcp::RioService>(&target, config, mapped, direct).await;
                continue;
            }
            check_mapped_connect::<tcp::TokioService>(&target, config, mapped, direct).await;
        }
    })
    .await
    .unwrap();
}

async fn check_mapped_connect<S: Service>(
    target: &TcpListener,
    config: Arc<agent_netd::config::runtime::RuntimeConfig>,
    mapped: SocketAddr,
    direct: bool,
) {
    let address = target.local_addr().unwrap();
    let service = S::start(
        &config.static_config.optimize.io,
        config.static_config.limits.max_connections,
    )
    .await
    .unwrap();
    let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (audit, writer) = AuditLog::start(io::sink());
    let stop = CancellationToken::new();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (stream, peer) = listener.accept().await.unwrap();
    let context = SessionContext {
        session_id: 1,
        generation: config.generation,
        client: peer,
    };
    let tcp = service.session(&stream);
    let task = tokio::spawn(serve(
        stream,
        context,
        config,
        audit.clone(),
        stop,
        Arc::new(Semaphore::new(1)),
        tcp,
    ));
    let exchange = async {
        let (mut peer, _) = target.accept().await.unwrap();
        if !direct {
            let mut greeting = [0; 3];
            peer.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            peer.write_all(&[5, 0]).await.unwrap();
            let mut packet = [0; 10];
            peer.read_exact(&mut packet).await.unwrap();
            assert_eq!(&packet[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
            assert_eq!(&packet[8..], &address.port().to_be_bytes());
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await.unwrap();
        }
        peer.write_all(b"ok").await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    };
    let client_exchange = async {
        assert_eq!(request(&mut client, mapped).await, 0);
        client.shutdown().await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ok");
    };
    tokio::join!(exchange, client_exchange);
    task.await.unwrap();
    drop(listener);
    service.shutdown().await.unwrap();
    drop(audit);
    writer.await.unwrap().unwrap();
}

#[tokio::test]
async fn audit_failure_prevents_new_connections_without_interrupting_existing_relay() {
    #[cfg(windows)]
    check_audit_failure::<tcp::RioService>().await;
    #[cfg(not(windows))]
    check_audit_failure::<tcp::TokioService>().await;
}

async fn check_audit_failure<S: Service>() {
    let mut policy = sample_policy();
    policy["acl"]["default"] = "allow".into();
    let config = load_policy(policy, true);
    timeout(Duration::from_secs(5), async {
        let service = S::start(
            &config.static_config.optimize.io,
            config.static_config.limits.max_connections,
        )
        .await
        .unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let (audit, writer) = AuditLog::start(FailAfterFirstWrite(false));
        let stop = CancellationToken::new();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let context = SessionContext {
            session_id: 1,
            generation: config.generation,
            client: peer,
        };
        let session_audit = audit.for_session(config.static_config.logging.access.enabled);
        let udp_slots = Arc::new(Semaphore::new(
            config.static_config.limits.max_udp_associations as usize,
        ));
        let tcp = service.session(&stream);
        let existing = tokio::spawn(serve(
            stream,
            context,
            config.clone(),
            session_audit,
            stop.clone(),
            udp_slots.clone(),
            tcp,
        ));
        assert_eq!(request(&mut client, target_address).await, 0);
        let (mut upstream, _) = target.accept().await.unwrap();

        // Trigger a writer failure only after the first session has become active.
        assert!(
            audit
                .record(
                    context,
                    Event::End {
                        command: None,
                        target: None,
                        result: Outcome::Completed,
                        duration_ms: 0,
                        bytes: None,
                    }
                )
                .await
        );
        assert!(writer.await.unwrap().is_err());
        let mut rejected_client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let context = SessionContext {
            session_id: 2,
            generation: config.generation,
            client: peer,
        };
        let session_audit = audit.for_session(config.static_config.logging.access.enabled);
        let tcp = service.session(&stream);
        let rejected = tokio::spawn(serve(stream, context, config, session_audit, stop, udp_slots, tcp));
        assert_eq!(request(&mut rejected_client, target_address).await, 1);
        rejected.await.unwrap();
        assert!(timeout(Duration::from_millis(100), target.accept()).await.is_err());

        client.write_all(b"still active").await.unwrap();
        let mut bytes = [0; 12];
        upstream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"still active");
        client.shutdown().await.unwrap();
        assert_eq!(
            upstream.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        upstream.write_all(b"ok").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ok");
        existing.await.unwrap();
        drop(listener);
        service.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transparent_connection_termination_is_audited_without_io_diagnostics() {
    for optimize_io in [false, true] {
        let mut policy = sample_policy();
        policy["acl"]["default"] = "allow".into();
        let config = load_policy(policy, optimize_io);
        #[cfg(windows)]
        if optimize_io {
            check_relay_termination::<tcp::RioService>(config).await;
            continue;
        }
        check_relay_termination::<tcp::TokioService>(config).await;
    }
}

async fn check_relay_termination<S: Service>(config: Arc<agent_netd::config::runtime::RuntimeConfig>) {
    timeout(Duration::from_secs(20), async {
        let service = S::start(&config.static_config.optimize.io, 1).await.unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let mut records = tempfile::tempfile().unwrap();
        let (audit, writer) = AuditLog::start(records.try_clone().unwrap());
        let mut diagnostics = tempfile::tempfile().unwrap();
        let subscriber = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(Mutex::new(diagnostics.try_clone().unwrap()))
                .finish(),
        );
        let stop = CancellationToken::new();
        // Graceful close, downstream reset, and upstream reset.
        let cases = [None, Some(true), Some(false)];
        for (index, reset_downstream) in cases.into_iter().enumerate() {
            let (client, accepted) =
                tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept(),);
            let mut client = client.unwrap();
            let (stream, peer) = accepted.unwrap();
            let tcp = service.session(&stream);
            let task = tokio::spawn(
                serve(
                    stream,
                    SessionContext {
                        session_id: index as u64 + 1,
                        generation: config.generation,
                        client: peer,
                    },
                    config.clone(),
                    audit.clone(),
                    stop.clone(),
                    Arc::new(Semaphore::new(1)),
                    tcp,
                )
                .with_subscriber(subscriber.clone()),
            );
            assert_eq!(request(&mut client, address).await, 0);
            let (mut target, _) = target.accept().await.unwrap();
            client.write_all(b"request").await.unwrap();
            let mut received = [0; 7];
            target.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"request");
            target.write_all(b"reply").await.unwrap();
            let mut received = [0; 5];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"reply");
            if reset_downstream == Some(true) {
                target.shutdown().await.unwrap();
                assert_eq!(client.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                client.set_zero_linger().unwrap();
                drop(client);
            } else {
                client.shutdown().await.unwrap();
                assert_eq!(target.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                if reset_downstream == Some(false) {
                    target.set_zero_linger().unwrap();
                    drop(target);
                } else {
                    target.shutdown().await.unwrap();
                    assert_eq!(client.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                }
            }
            task.await.unwrap();
        }
        drop(listener);
        service.shutdown().await.unwrap();
        drop(audit);
        writer.await.unwrap().unwrap();
        records.seek(SeekFrom::Start(0)).unwrap();
        let mut text = String::new();
        records.read_to_string(&mut text).unwrap();
        let ends: Vec<_> = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["event"] == "end")
            .collect();
        assert_eq!(ends.len(), cases.len());
        for (index, (event, reset_downstream)) in ends.iter().zip(cases).enumerate() {
            assert_eq!(event["session_id"], index as u64 + 1);
            assert_eq!(
                event["result"],
                if reset_downstream.is_some() {
                    "connection_closed"
                } else {
                    "completed"
                }
            );
            if reset_downstream.is_some() {
                assert!(event["bytes"]["client_to_target"].is_u64());
                assert!(event["bytes"]["target_to_client"].is_u64());
            } else {
                assert_eq!(event["bytes"]["client_to_target"], 7);
                assert_eq!(event["bytes"]["target_to_client"], 5);
            }
        }
        diagnostics.seek(SeekFrom::Start(0)).unwrap();
        let mut text = String::new();
        diagnostics.read_to_string(&mut text).unwrap();
        assert!(!text.contains("SOCKS5 session I/O failed"), "{text}");
    })
    .await
    .unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn rio_session_shutdown_drains_before_final_audit() {
    let mut policy = sample_policy();
    policy["acl"]["default"] = "allow".into();
    let config = load_policy(policy, true);
    timeout(Duration::from_secs(10), async {
        let service = tcp::RioService::start(
            &config.static_config.optimize.io,
            config.static_config.limits.max_connections,
        )
        .await
        .unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let mut records = tempfile::tempfile().unwrap();
        let (audit, writer) = AuditLog::start(records.try_clone().unwrap());
        let stop = CancellationToken::new();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(Listener::local_addr(&listener).unwrap()),
            Listener::accept(&mut listener),
        );
        let mut client = client.unwrap();
        let (stream, peer) = accepted.unwrap();
        let tcp = service.session(&stream);
        let session = serve(
            stream,
            SessionContext {
                session_id: 1,
                generation: config.generation,
                client: peer,
            },
            config,
            audit.clone(),
            stop.clone(),
            Arc::new(Semaphore::new(1)),
            tcp,
        );
        tokio::pin!(session);
        let exchange = async {
            assert_eq!(request(&mut client, address).await, 0);
            let (mut peer, _) = target.accept().await.unwrap();
            client.write_all(b"active").await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"active");
            peer
        };
        let _peer = tokio::select! {
            () = &mut session => panic!("session ended with the reverse receive pending"),
            peer = exchange => peer,
        };
        // Make both cancellation and worker retirement ready before the session can poll again.
        drop(listener);
        stop.cancel();
        service.shutdown().await.unwrap();
        session.await;
        drop(audit);
        writer.await.unwrap().unwrap();
        records.seek(SeekFrom::Start(0)).unwrap();
        let mut text = String::new();
        records.read_to_string(&mut text).unwrap();
        let end = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["event"] == "end")
            .unwrap();
        assert_eq!(end["result"], "shutdown");
    })
    .await
    .unwrap();
}
