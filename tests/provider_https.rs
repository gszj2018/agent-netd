//! Exercise cancellation while the upstream is still open, without process-wide signals.

use std::{fs, io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};

use agent_netd::{
    audit::{AuditLog, SessionContext},
    config::load_config,
    socks5::serve,
    tcp::{self, Listener, Service},
};

use support::{
    config::{path_value, sample_config, sample_policy, yaml_text},
    provider::{connect_tls, root_ca, tls_endpoint, write_file},
};

mod support;

#[derive(Clone, Copy, Debug)]
enum Stage {
    SocksGreeting,
    ClientHello,
    EventStream,
}

async fn read_through(stream: &mut (impl AsyncRead + Unpin), suffix: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(suffix) {
        assert!(bytes.len() < 8192);
        bytes.push(stream.read_u8().await.unwrap());
    }
    bytes
}

async fn check_cancellation<S: Service>(stage: Stage) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let downstream = root_ca("Cancellation Downstream Root");
    let upstream = root_ca("Cancellation Upstream Root");
    write_file(&root, "downstream.crt", &downstream.pem());
    write_file(&root, "downstream.key", &downstream.key().serialize_pem());
    write_file(&root, "upstream.crt", &upstream.pem());
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let port = address.port();
    let mut main = sample_config(&root.join("policy.yaml"));
    main["provider_auth"]["ca"]["cert_file"] = path_value(&root.join("downstream.crt"));
    main["provider_auth"]["ca"]["key_file"] = path_value(&root.join("downstream.key"));
    main["provider_auth"]["upstream_ca_file"] = path_value(&root.join("upstream.crt"));
    let mut policy = sample_policy();
    policy["acl"]["default"] = "allow".into();
    policy["provider_auth"]["targets"]["localhost"] =
        yaml_serde::from_str("auth: {kind: bearer}\nmapping: {}").unwrap();
    if matches!(stage, Stage::SocksGreeting) {
        policy["upstream"]["socks"] = address.to_string().into();
    }
    write_file(&root, "config.yaml", &yaml_text(&main));
    write_file(&root, "policy.yaml", &yaml_text(&policy));
    let config = load_config(&root.join("config.yaml")).unwrap().into_config();
    let service = S::start(&config.static_config.optimize.io, 1).await.unwrap();
    let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    let (stream, peer) = accepted.unwrap();
    let (force, stop) = watch::channel(false);
    let records = root.join("audit.jsonl");
    let (audit, writer) = AuditLog::start(fs::File::create(&records).unwrap());
    let session = serve(
        stream,
        SessionContext {
            session_id: 1,
            generation: config.generation,
            client: peer,
        },
        config,
        audit,
        stop,
        Arc::new(Semaphore::new(1)),
        service.session(),
    );
    let exercise = async {
        let mut client = connect_tls(client.unwrap(), "localhost", port, &root, false).await;
        let request = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let (mut remote, _) = target.accept().await.unwrap();
        match stage {
            Stage::SocksGreeting => {
                let mut greeting = [0; 3];
                remote.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                drop(client);
            }
            Stage::ClientHello => {
                // Keep both peers alive until the proxy cancels the pending TLS handshake.
                let mut header = [0; 5];
                remote.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 22);
                let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                remote.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello[0], 1);
                force.send_replace(true);
            }
            Stage::EventStream => {
                let mut tls = tls_endpoint("localhost", &upstream, &[b"http/1.1"])
                    .accept(&mut remote)
                    .await
                    .unwrap();
                let head = read_through(&mut tls, b"\r\n\r\n").await;
                assert!(head.starts_with(b"GET / HTTP/1.1\r\n"));
                // The first event must reach the client while the response is still incomplete.
                let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                                 Content-Length: 4096\r\n\r\ndata: first\n\n";
                tls.write_all(response).await.unwrap();
                tls.flush().await.unwrap();
                let response = read_through(&mut client, b"data: first\n\n").await;
                assert!(response.starts_with(b"HTTP/1.1 200"));
                drop(client);
            }
        }
        // Do not close the fixture or shut down the service to make the upstream exit.
        if let Err(error) = tokio::io::copy(&mut remote, &mut tokio::io::sink()).await {
            assert!(matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ));
        }
    };
    tokio::join!(session, exercise);
    drop(listener);
    service.shutdown().await.unwrap();
    writer.await.unwrap().unwrap();
    let events: Vec<serde_json::Value> = fs::read_to_string(records)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let (end, requests) = events.split_last().unwrap();
    assert_eq!(end["event"], "end");
    let mut completions = requests.iter().filter(|event| event["event"] == "http_end");
    let completion = completions.next().unwrap();
    assert!(completions.next().is_none());
    assert_eq!(completion["request_id"], 1);
    if matches!(stage, Stage::ClientHello) {
        assert_eq!(completion["result"], "shutdown");
        assert_eq!(end["result"], "shutdown");
    } else {
        assert_eq!(completion["result"], "cancelled");
    }
    if matches!(stage, Stage::EventStream) {
        assert_eq!(completion["status"], 200);
        assert_eq!(end["bytes"]["target_to_client"], b"data: first\n\n".len());
    }
}

#[tokio::test]
async fn provider_cancellation_releases_upstreams_and_drains_http_audits_before_end() {
    for stage in [Stage::SocksGreeting, Stage::ClientHello, Stage::EventStream] {
        timeout(Duration::from_secs(15), check_cancellation::<tcp::TokioService>(stage))
            .await
            .unwrap_or_else(|_| panic!("Tokio cancellation stalled at {stage:?}"));
        #[cfg(windows)]
        timeout(Duration::from_secs(15), check_cancellation::<tcp::RioService>(stage))
            .await
            .unwrap_or_else(|_| panic!("RIO cancellation stalled at {stage:?}"));
    }
}
