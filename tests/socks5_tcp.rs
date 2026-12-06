use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

use agent_netd::{
    audit::{AuditLog, Event, Outcome, SessionContext},
    config::load_config,
    destination::{Destination, Host},
    outbound,
    relay::TransferStats,
    socks5::serve,
};

#[tokio::test]
async fn direct_connector_establishes_loopback_tcp() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = Destination::new(Host::Ip(address.ip()), address.port()).unwrap();
        let (stream, accepted) = tokio::join!(outbound::connect(&target), listener.accept());
        let stream = stream.unwrap();
        let (peer, source) = accepted.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        assert_eq!(stream.local_addr().unwrap(), source);
        assert_eq!(peer.peer_addr().unwrap(), source);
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
    let SocketAddr::V4(target) = target else {
        panic!("expected IPv4 fixture")
    };
    let mut packet = vec![5, 1, 0, 5, 1, 0, 1];
    packet.extend(target.ip().octets());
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

#[tokio::test]
async fn audit_failure_prevents_new_connections_without_interrupting_existing_relay() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config_file = root.join("config.yaml");
    let log_file = root.join("requests.jsonl");
    let text = include_str!("../configs/config.yaml")
        .replace("default: \"deny\"", "default: \"allow\"")
        .replace(
            "\"/var/log/agent-netd/requests.jsonl\"",
            &format!("{:?}", log_file.to_str().unwrap()),
        );
    fs::write(&config_file, text).unwrap();
    fs::write(&log_file, []).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&config_file, &log_file] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let (config, _) = load_config(&config_file).unwrap().open_request_log().unwrap();
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = target.local_addr().unwrap();
        let (audit, writer) = AuditLog::start(FailAfterFirstWrite(false));
        let (force, stop) = watch::channel(false);
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, peer) = listener.accept().await.unwrap();
        let context = SessionContext {
            session_id: 1,
            generation: config.generation,
            client: peer,
        };
        let existing = tokio::spawn(serve(stream, context, config.clone(), audit.clone(), stop.clone()));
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
                        bytes: TransferStats::default()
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
        let rejected = tokio::spawn(serve(stream, context, config, audit, stop));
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
        drop(force);
    })
    .await
    .unwrap();
}
