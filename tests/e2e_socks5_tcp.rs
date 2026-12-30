use std::{fs, io, net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use support::{
    config::{path_value, set_io_optimizations},
    socks5::Server,
};

mod support;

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
            assert_eq!(&bytes, b"active");
            let mut pending = server.connect().await;
            negotiate(&mut pending).await;
            server.stop_on_unix().await;
            assert_closed(&mut active).await;
            assert_closed(&mut peer).await;
            assert_closed(&mut pending).await;
            server.wait_for_end(active.local_addr().unwrap(), "shutdown").await;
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
    let mut server = Server::start(&root, |main, policy| {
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
        assert!(failed["bytes"]["client_to_target"].is_u64());
        assert!(failed["bytes"]["target_to_client"].is_u64());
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

        server.stop_on_unix().await;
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

#[tokio::test]
async fn json_diagnostics_and_access_records_use_separate_streams() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut server = Server::start(&root, |main, _| {
        main["logging"]["error"]["format"] = "json".into();
    })
    .await;
    timeout(Duration::from_secs(10), async {
        let mut client = server.connect().await;
        let listener = client.peer_addr().unwrap().to_string();
        negotiate(&mut client).await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut request = b"\x05\x01\x00\x03\x09localhost".to_vec();
        request.extend(target.local_addr().unwrap().port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        assert_eq!(reply(&mut client).await, 2);
        assert_closed(&mut client).await;
        let end = server.wait_for_end(client.local_addr().unwrap(), "denied").await;
        server.stop_on_unix().await;
        let records = server.records();
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "decision" && r["session_id"] == end["session_id"])
        );
        assert!(
            records
                .iter()
                .all(|r| r["event"].is_string() && r.get("level").is_none())
        );
        let diagnostics = fs::read_to_string(&server.stderr).unwrap();
        let mut ready = false;
        for line in diagnostics.lines() {
            let entry: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(entry["level"].is_string() && entry.get("event").is_none());
            ready |= entry["fields"]["listen"] == listener && entry["fields"]["generation"] == end["generation"];
        }
        assert!(ready);
    })
    .await
    .expect("JSON diagnostic deadline");
}

async fn verify_disabled_access_log() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut server = Server::start(&root, |main, _| {
        main["logging"]["access"]["enabled"] = false.into();
        set_io_optimizations(main, false);
    })
    .await;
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

        server.stop_on_unix().await;
        assert!(fs::read(&server.stdout).unwrap().is_empty());
        assert!(!fs::read(&server.stderr).unwrap().is_empty());
    })
    .await
    .expect("disabled access log E2E deadline");
}
