use std::{
    fs::{self, File},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

use support::config::{path_value, sample_config, sample_policy, yaml_text};
use yaml_serde::Value as YamlValue;

mod support;

// The production CLI requires a nonzero listen port. Obtain a candidate from the OS,
// then release it immediately before starting our child. A bind race must fail the test.
struct Server {
    child: Child,
    stderr: PathBuf,
    stdout: PathBuf,
    address: SocketAddr,
}

impl Server {
    async fn start(root: &Path, customize: impl FnOnce(&mut YamlValue, &mut YamlValue)) -> Self {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let config = root.join("config.yaml");
        let policy = root.join("policy.yaml");
        let stdout = root.join("stdout.jsonl");
        let stderr = root.join("stderr.txt");
        let mut main = sample_config(&policy);
        main["server"]["listen"] = address.to_string().into();
        main["limits"]["max_connections"] = 2.into();
        let mut policy_config = sample_policy();
        policy_config["acl"]["rules"] = yaml_serde::from_str("[{ cidr: 127.0.0.1, action: allow }]").unwrap();
        customize(&mut main, &mut policy_config);
        fs::write(&config, yaml_text(&main)).unwrap();
        fs::write(&policy, yaml_text(&policy_config)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_agent-netd"));
        command
            .current_dir(root)
            .args(["serve", "--config", "config.yaml"])
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_FDNAMES")
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap());
        drop(reservation);
        let mut server = Self {
            child: command.spawn().unwrap(),
            stderr,
            stdout,
            address,
        };
        timeout(Duration::from_secs(10), async {
            loop {
                let text = fs::read_to_string(&server.stderr).unwrap_or_default();
                assert!(
                    server.child.try_wait().unwrap().is_none(),
                    "server exited before readiness: {text}"
                );
                if text.contains("SOCKS5 listener ready") {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server readiness deadline");
        server
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.address).await.unwrap()
    }

    fn records(&self) -> Vec<Value> {
        let text = fs::read_to_string(&self.stdout).unwrap();
        // An in-progress last record may not yet have its newline.
        text.split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    async fn wait_for_end(&self, client: SocketAddr, result: &str) -> Value {
        let client = client.to_string();
        timeout(Duration::from_secs(6), async {
            loop {
                if let Some(record) = self
                    .records()
                    .into_iter()
                    .find(|record| record["event"] == "end" && record["client"] == client && record["result"] == result)
                {
                    return record;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing end event {result} for {client}: {:?}", self.records()))
    }

    #[cfg(unix)]
    async fn stop(&mut self) {
        assert!(self.child.try_wait().unwrap().is_none());
        // Send SIGTERM only to the still-owned child. No process discovery or group signal.
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "service exit failed: {}",
                        fs::read_to_string(&self.stderr).unwrap()
                    );
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shutdown deadline");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

async fn negotiate(client: &mut TcpStream) {
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
}

fn ipv4_request(command: u8, address: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(address) = address else {
        panic!("expected IPv4 fixture")
    };
    let mut request = vec![5, command, 0, 1];
    request.extend(address.ip().octets());
    request.extend(address.port().to_be_bytes());
    request
}

async fn reply(client: &mut TcpStream) -> u8 {
    let mut header = [0; 4];
    client.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 5);
    assert_eq!(header[2], 0);
    let mut address_and_port = vec![
        0;
        match header[3] {
            1 => 6,
            4 => 18,
            other => panic!("unexpected reply type {other}"),
        }
    ];
    client.read_exact(&mut address_and_port).await.unwrap();
    header[1]
}

async fn assert_closed(client: &mut TcpStream) {
    match client.read_u8().await {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        result => panic!("expected closed connection, received {result:?}"),
    }
}

#[tokio::test]
async fn socks5_tcp_service_and_audit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let server = Server::start(&root, |_, _| {}).await;
    #[cfg(unix)]
    let mut server = server;
    timeout(Duration::from_secs(25), async {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = target_listener.local_addr().unwrap();
        // ACL denial is for a domain-typed request, even if the destination could be local.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        let mut request = vec![5, 1, 0, 3, 9];
        request.extend(b"localhost");
        request.extend(target.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        assert_eq!(reply(&mut client).await, 2);
        assert_closed(&mut client).await;
        let denied = server.wait_for_end(client.local_addr().unwrap(), "denied").await;
        assert!(
            timeout(Duration::from_millis(100), target_listener.accept())
                .await
                .is_err()
        );
        let records = server.records();
        let decision = records
            .iter()
            .find(|r| r["session_id"] == denied["session_id"] && r["event"] == "decision")
            .unwrap();
        assert_eq!(decision["acl"]["allowed"], false);
        assert_eq!(decision["acl"]["reason"], "default");
        assert_eq!(decision["target"]["type"], "domain");

        // Send application bytes in the same write as the request; preserve half-close in both directions.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        let mut request = ipv4_request(1, target);
        let payload = b"private application bytes";
        request.extend(payload);
        client.write_all(&request).await.unwrap();
        assert_eq!(reply(&mut client).await, 0);
        let (mut peer, _) = target_listener.accept().await.unwrap();
        client.shutdown().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, payload);
        peer.write_all(b"reply after half-close").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"reply after half-close");
        let completed = server.wait_for_end(client.local_addr().unwrap(), "completed").await;
        assert_eq!(completed["bytes"]["client_to_target"], payload.len());
        assert_eq!(completed["bytes"]["target_to_client"], data.len());
        assert!(
            !fs::read_to_string(&server.stdout)
                .unwrap()
                .contains("private application bytes")
        );
        let records = server.records();
        let decision = records
            .iter()
            .find(|r| r["session_id"] == completed["session_id"] && r["event"] == "decision")
            .unwrap();
        assert_eq!(decision["acl"]["reason"], "allow_rule");
        assert_eq!(decision["route"], "direct");

        for command in [2, 3, 99] {
            let mut client = server.connect().await;
            negotiate(&mut client).await;
            client.write_all(&ipv4_request(command, target)).await.unwrap();
            assert_eq!(reply(&mut client).await, 7);
            assert_closed(&mut client).await;
        }
        assert!(
            timeout(Duration::from_millis(100), target_listener.accept())
                .await
                .is_err()
        );

        let mut first = server.connect().await;
        negotiate(&mut first).await;
        let mut second = server.connect().await;
        negotiate(&mut second).await;
        let mut excess = server.connect().await;
        assert_closed(&mut excess).await;

        // Incomplete handshakes release their sessions on client EOF.
        first.shutdown().await.unwrap();
        second.shutdown().await.unwrap();
        assert_closed(&mut first).await;
        assert_closed(&mut second).await;
        server.wait_for_end(first.local_addr().unwrap(), "io_error").await;
        server.wait_for_end(second.local_addr().unwrap(), "io_error").await;
        let mut replacement = server.connect().await;
        negotiate(&mut replacement).await;
        replacement.shutdown().await.unwrap();
        assert_closed(&mut replacement).await;
        server.wait_for_end(replacement.local_addr().unwrap(), "io_error").await;

        #[cfg(unix)]
        {
            // Shutdown cancels both an active relay and an incomplete handshake.
            let mut active = server.connect().await;
            negotiate(&mut active).await;
            active.write_all(&ipv4_request(1, target)).await.unwrap();
            assert_eq!(reply(&mut active).await, 0);
            let (mut peer, _) = target_listener.accept().await.unwrap();
            active.write_all(b"active").await.unwrap();
            let mut bytes = [0; 6];
            peer.read_exact(&mut bytes).await.unwrap();
            let mut pending = server.connect().await;
            negotiate(&mut pending).await;
            server.stop().await;
            assert_closed(&mut active).await;
            assert_closed(&mut peer).await;
            assert_closed(&mut pending).await;
            let shutdown = server.wait_for_end(active.local_addr().unwrap(), "shutdown").await;
            assert_eq!(shutdown["bytes"]["client_to_target"], 6);
            server.wait_for_end(pending.local_addr().unwrap(), "shutdown").await;
        }
    })
    .await
    .expect("SOCKS5 E2E deadline");
    drop(server);
    verify_upstream().await;
    verify_disabled_access_log().await;
}

async fn mock_authenticated_connect(listener: &TcpListener, request: &[u8]) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 2]);
    stream.write_all(&[5, 2]).await.unwrap();
    let expected = b"\x01\x0bfixtureuser\x0bfixturepass";
    let mut auth = vec![0; expected.len()];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, expected);
    stream.write_all(&[1, 0]).await.unwrap();
    let mut packet = vec![0; request.len()];
    stream.read_exact(&mut packet).await.unwrap();
    assert_eq!(packet, request);
    stream
}

async fn verify_upstream() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let credentials = root.join("credentials.yaml");
    fs::write(
        &credentials,
        "api_keys: {}\nupstream_auths:\n  mock:\n    username: fixtureuser\n    password: fixturepass\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = direct.local_addr().unwrap();
    let server = Server::start(&root, |main, policy| {
        policy["acl"]["rules"]
            .as_sequence_mut()
            .unwrap()
            .push(yaml_serde::from_str("{ domain: localhost, action: allow }").unwrap());
        policy["upstream"]["socks"] = upstream.local_addr().unwrap().to_string().into();
        policy["upstream"]["auth"] = "mock".into();
        policy["upstream"]["exclude"] = yaml_serde::from_str("[{ cidr: 127.0.0.1 }]").unwrap();
        main["secrets"]["file"] = path_value(&credentials);
        main["logging"]["error"]["level"] = "debug".into();
    })
    .await;
    timeout(Duration::from_secs(20), async {
        // A domain request goes to the upstream, even when its name resolves to a directly excluded IP.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        let mut request = b"\x05\x01\x00\x03\x0aLOCALHOST.".to_vec();
        request.extend(target.port().to_be_bytes());
        request.extend(b"request payload");
        client.write_all(&request).await.unwrap();
        let mut normalized = b"\x05\x01\x00\x03\x09localhost".to_vec();
        normalized.extend(target.port().to_be_bytes());
        let mut peer = mock_authenticated_connect(&upstream, &normalized).await;
        let bound = b"\x05\x00\x00\x03\x0bbound.local\x12\x34";
        peer.write_all(&[bound.as_slice(), b"upstream payload"].concat())
            .await
            .unwrap();
        let mut bound_reply = vec![0; bound.len()];
        client.read_exact(&mut bound_reply).await.unwrap();
        assert_eq!(bound_reply, bound);
        client.shutdown().await.unwrap();
        let mut payload = Vec::new();
        peer.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"request payload");
        peer.shutdown().await.unwrap();
        let mut payload = Vec::new();
        client.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"upstream payload");
        let completed = server.wait_for_end(client.local_addr().unwrap(), "completed").await;
        assert_eq!(completed["bytes"]["client_to_target"], 15);
        assert_eq!(completed["bytes"]["target_to_client"], 16);

        // A failed upstream CONNECT is preserved and must not fall back to reachable localhost.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        client.write_all(&normalized).await.unwrap();
        let mut peer = mock_authenticated_connect(&upstream, &normalized).await;
        peer.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(reply(&mut client).await, 5);
        assert_closed(&mut client).await;
        assert_closed(&mut peer).await;
        let failed = server
            .wait_for_end(client.local_addr().unwrap(), "connect_failed")
            .await;
        assert!(timeout(Duration::from_millis(100), direct.accept()).await.is_err());

        // An IP request matches the exclusion and uses the direct connector.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        client.write_all(&ipv4_request(1, target)).await.unwrap();
        assert_eq!(reply(&mut client).await, 0);
        let (mut peer, _) = direct.accept().await.unwrap();
        client.shutdown().await.unwrap();
        peer.shutdown().await.unwrap();
        assert_closed(&mut client).await;
        let excluded = server.wait_for_end(client.local_addr().unwrap(), "completed").await;

        // ACL denial precedes upstream dialing as well as direct connection establishment.
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        let mut denied_request = vec![5, 1, 0, 4];
        denied_request.extend(std::net::Ipv6Addr::LOCALHOST.octets());
        denied_request.extend(target.port().to_be_bytes());
        client.write_all(&denied_request).await.unwrap();
        assert_eq!(reply(&mut client).await, 2);
        assert_closed(&mut client).await;
        let denied = server.wait_for_end(client.local_addr().unwrap(), "denied").await;
        assert!(timeout(Duration::from_millis(100), upstream.accept()).await.is_err());
        assert!(timeout(Duration::from_millis(100), direct.accept()).await.is_err());

        let records = server.records();
        for (end, route) in [
            (completed, Some("upstream")),
            (failed, Some("upstream")),
            (excluded, Some("direct")),
            (denied, None),
        ] {
            let decision = records
                .iter()
                .find(|record| record["event"] == "decision" && record["session_id"] == end["session_id"])
                .unwrap();
            assert_eq!(decision["route"].as_str(), route);
        }
        for path in [&server.stdout, &server.stderr] {
            let text = fs::read_to_string(path).unwrap();
            assert!(!text.contains("fixtureuser"));
            assert!(!text.contains("fixturepass"));
            assert!(!text.contains("upstream payload"));
        }
    })
    .await
    .expect("upstream SOCKS5 E2E deadline");
}

async fn verify_disabled_access_log() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let server = Server::start(&root, |main, _| {
        main["logging"]["access"]["enabled"] = false.into();
    })
    .await;
    #[cfg(unix)]
    let mut server = server;
    timeout(Duration::from_secs(10), async {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let mut client = server.connect().await;
        negotiate(&mut client).await;
        client.write_all(&ipv4_request(1, address)).await.unwrap();
        assert_eq!(reply(&mut client).await, 0);
        let (mut peer, _) = target.accept().await.unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut payload = Vec::new();
        peer.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"hello");
        peer.write_all(b"world").await.unwrap();
        peer.shutdown().await.unwrap();
        client.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"helloworld");

        let mut client = server.connect().await;
        negotiate(&mut client).await;
        let mut denied = b"\x05\x01\x00\x03\x09localhost".to_vec();
        denied.extend(address.port().to_be_bytes());
        client.write_all(&denied).await.unwrap();
        assert_eq!(reply(&mut client).await, 2);
        assert_closed(&mut client).await;
        assert!(timeout(Duration::from_millis(100), target.accept()).await.is_err());

        #[cfg(unix)]
        server.stop().await;
        assert!(fs::read(&server.stdout).unwrap().is_empty());
        assert!(
            fs::read_to_string(&server.stderr)
                .unwrap()
                .contains("SOCKS5 listener ready")
        );
    })
    .await
    .expect("disabled access log E2E deadline");
}
