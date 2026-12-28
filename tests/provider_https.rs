//! Exercise Provider session failures and cancellation with local TLS peers and no process-wide signals.

use std::{
    fs,
    io::{self, Write},
    sync::{Arc, mpsc},
    time::Duration,
};

use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, client::TlsStream};
use tokio_util::sync::CancellationToken;

use agent_netd::{
    audit::{AuditLog, Event, SessionContext},
    config::{load_config, runtime::RuntimeConfig},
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

struct Fixture {
    temp: TempDir,
    target: TcpListener,
    port: u16,
    upstream: TlsAcceptor,
    config: Arc<RuntimeConfig>,
}

impl Fixture {
    async fn new(via_socks: bool, h2: bool) -> Self {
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
        if h2 {
            main["provider_auth"]["h2"] = true.into();
        }
        if via_socks {
            policy["upstream"]["socks"] = address.to_string().into();
        }
        write_file(&root, "config.yaml", &yaml_text(&main));
        write_file(&root, "policy.yaml", &yaml_text(&policy));
        let config = load_config(&root.join("config.yaml")).unwrap().into_config();
        let upstream = tls_endpoint("localhost", &upstream, &[b"http/1.1"]);
        Self {
            temp,
            target,
            port,
            upstream,
            config,
        }
    }

    async fn request(&self, client: &mut TlsStream<TcpStream>) {
        let request = format!("GET / HTTP/1.1\r\nHost: localhost:{}\r\n\r\n", self.port);
        client.write_all(request.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
    }

    fn output(&self) -> fs::File {
        fs::File::create(self.temp.path().join("audit.jsonl")).unwrap()
    }

    fn records(&self) -> Vec<Value> {
        fs::read_to_string(self.temp.path().join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["session_id"] == 1)
            .collect()
    }

    async fn accept_request(&self, path: &str) -> tokio_rustls::server::TlsStream<TcpStream> {
        let (stream, _) = self.target.accept().await.unwrap();
        let mut remote = self.upstream.accept(stream).await.unwrap();
        let head = read_through(&mut remote, b"\r\n\r\n").await;
        assert!(head.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
        remote
    }

    async fn run<S: Service>(
        &self,
        audit: AuditLog,
        exercise: impl AsyncFnOnce(TlsStream<TcpStream>, CancellationToken),
    ) {
        let config = self.config.clone();
        let service = S::start(&config.static_config.optimize.io, 1).await.unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let (stream, peer) = accepted.unwrap();
        let stop = CancellationToken::new();
        let session = serve(
            stream,
            SessionContext {
                session_id: 1,
                generation: config.generation,
                client: peer,
            },
            config,
            audit,
            stop.clone(),
            Arc::new(Semaphore::new(1)),
            service.session(),
        );
        let peers = async {
            let h2 = self.config.static_config.provider_tls.h2;
            let client = connect_tls(client.unwrap(), "localhost", self.port, self.temp.path(), h2).await;
            exercise(client, stop).await;
        };
        tokio::join!(session, peers);
        drop(listener);
        service.shutdown().await.unwrap();
    }
}

async fn wait_for_upstream_close(mut remote: TcpStream) {
    if let Err(error) = tokio::io::copy(&mut remote, &mut tokio::io::sink()).await {
        assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
        ));
    }
}

async fn check_cancellation<S: Service>(stage: Stage) {
    let fixture = Fixture::new(matches!(stage, Stage::SocksGreeting), false).await;
    let (audit, writer) = AuditLog::start(fixture.output());
    fixture
        .run::<S>(audit, async |mut client, force| {
            fixture.request(&mut client).await;
            let (mut remote, _) = fixture.target.accept().await.unwrap();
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
                    force.cancel();
                }
                Stage::EventStream => {
                    let mut tls = fixture.upstream.accept(&mut remote).await.unwrap();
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
            wait_for_upstream_close(remote).await;
        })
        .await;
    writer.await.unwrap().unwrap();
    let events = fixture.records();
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

struct PausedAudit {
    log: AuditLog,
    writer: JoinHandle<io::Result<()>>,
    paused: oneshot::Receiver<()>,
    resume: mpsc::Sender<io::Result<()>>,
}

impl PausedAudit {
    fn new(output: fs::File) -> Self {
        struct Writer {
            output: fs::File,
            started: Option<oneshot::Sender<()>>,
            resume: mpsc::Receiver<io::Result<()>>,
        }

        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if let Some(started) = self.started.take() {
                    started.send(()).unwrap();
                    self.resume
                        .recv_timeout(Duration::from_secs(15))
                        .map_err(io::Error::other)??;
                }
                self.output.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.output.flush()
            }
        }

        let (started, paused) = oneshot::channel();
        let (resume, receiver) = mpsc::channel();
        let (log, writer) = AuditLog::start(Writer {
            output,
            started: Some(started),
            resume: receiver,
        });
        Self {
            log,
            writer,
            paused,
            resume,
        }
    }
}

#[tokio::test]
async fn failed_audit_rejects_requests_without_reusing_or_opening_an_upstream_connection() {
    timeout(Duration::from_secs(15), async {
        let fixture = Fixture::new(false, false).await;
        let PausedAudit {
            log,
            writer,
            paused,
            resume,
        } = PausedAudit::new(fixture.output());
        fixture
            .run::<tcp::TokioService>(log, async |mut client, _force| {
                paused.await.unwrap();
                let invalid = format!(
                    "GET / HTTP/1.1\r\nHost: localhost:{}\r\nConnection: Authorization\r\n\r\n",
                    fixture.port
                );
                client.write_all(invalid.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
                tokio::select! {
                    biased;
                    result = fixture.target.accept() => panic!("rejected request opened an upstream: {result:?}"),
                    head = read_through(&mut client, b"\r\n\r\n") => assert!(head.starts_with(b"HTTP/1.1 403")),
                }
                fixture.request(&mut client).await;
                let mut remote = fixture.accept_request("/").await;
                remote
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                remote.flush().await.unwrap();
                assert!(
                    read_through(&mut client, b"\r\n\r\nok")
                        .await
                        .starts_with(b"HTTP/1.1 200")
                );
                resume.send(Err(io::ErrorKind::BrokenPipe.into())).unwrap();
                assert_eq!(writer.await.unwrap().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                fixture.request(&mut client).await;
                tokio::select! {
                    biased;
                    result = fixture.target.accept() => panic!("new connection after audit failure: {result:?}"),
                    result = remote.read_u8() => panic!("idle connection changed after audit failure: {result:?}"),
                    head = read_through(&mut client, b"\r\n\r\n") => assert!(head.starts_with(b"HTTP/1.1 503")),
                }
            })
            .await;
    })
    .await
    .expect("audit failure deadline");
}

async fn fill_audit_queue(log: &AuditLog, bound: std::net::SocketAddr) {
    // Fill from a different session. A cooperative yield must not look like a full queue.
    let context = SessionContext {
        session_id: 2,
        generation: 1,
        client: bound,
    };
    loop {
        tokio::task::consume_budget().await;
        let send = log.record(context, Event::UdpAssociation { bound });
        tokio::select! {
            biased;
            logged = tokio::task::unconstrained(send) => assert!(logged),
            () = std::future::ready(()) => return,
        }
    }
}

#[tokio::test]
async fn shutdown_drains_a_backpressured_http_completion_exactly_once() {
    timeout(Duration::from_secs(15), async {
        let fixture = Fixture::new(false, false).await;
        let PausedAudit {
            log,
            writer,
            paused,
            resume,
        } = PausedAudit::new(fixture.output());
        fixture
            .run::<tcp::TokioService>(log.clone(), async |mut client, force| {
                paused.await.unwrap();
                fixture.request(&mut client).await;
                let mut remote = fixture.accept_request("/").await;
                remote
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                    .await
                    .unwrap();
                remote.flush().await.unwrap();
                assert!(
                    read_through(&mut client, b"\r\n\r\na")
                        .await
                        .starts_with(b"HTTP/1.1 200")
                );

                fill_audit_queue(&log, fixture.target.local_addr().unwrap()).await;
                remote.write_all(b"b").await.unwrap();
                remote.flush().await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), b'b');
                force.cancel();
                // The upstream must be retired before we allow the blocked completion to reach the writer.
                wait_for_upstream_close(remote.into_inner().0).await;
                resume.send(Ok(())).unwrap();
            })
            .await;
        drop(log);
        writer.await.unwrap().unwrap();
        let events = fixture.records();
        let order: Vec<_> = events.iter().map(|event| event["event"].as_str().unwrap()).collect();
        assert_eq!(order, ["decision", "http_decision", "http_response", "http_end", "end"]);
        assert_eq!(events[3]["request_id"], 1);
        assert_eq!(events[3]["status"], 200);
        assert_eq!(events[3]["result"], "completed");
        assert_eq!(events[4]["result"], "shutdown");
    })
    .await
    .expect("backpressured shutdown deadline");
}

#[tokio::test]
async fn truncated_upstream_body_fails_only_its_http2_stream() {
    timeout(Duration::from_secs(15), async {
        let fixture = Fixture::new(false, true).await;
        let (audit, writer) = AuditLog::start(fixture.output());
        fixture
            .run::<tcp::TokioService>(audit, async |client, _force| {
                let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
                let mut tasks = JoinSet::new();
                tasks.spawn(connection);
                let request = |path: &str| {
                    Request::get(format!("https://localhost:{}{path}", fixture.port))
                        .body(Empty::<Bytes>::new())
                        .unwrap()
                };
                // Keep both downstream streams active on one connection, each with a distinct HTTP/1.1 upstream.
                let start = async |path: &str| {
                    let mut remote = fixture.accept_request(path).await;
                    remote
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                        .await
                        .unwrap();
                    remote.flush().await.unwrap();
                    remote
                };
                let (response, mut broken) = tokio::join!(sender.send_request(request("/broken")), start("/broken"));
                let mut body = response.unwrap().into_body();
                assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "a");
                let (response, mut healthy) = tokio::join!(sender.send_request(request("/healthy")), start("/healthy"));
                let response = response.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                broken.shutdown().await.unwrap();
                drop(broken);
                assert!(body.collect().await.is_err());
                healthy.write_all(b"b").await.unwrap();
                healthy.flush().await.unwrap();
                assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "ab");
                tasks.shutdown().await;
            })
            .await;
        writer.await.unwrap().unwrap();
        let events = fixture.records();
        let (end, requests) = events.split_last().unwrap();
        assert_eq!(end["event"], "end");
        if end["result"] == "completed" {
            // Include the first data frame of the failed stream as well as the complete healthy response.
            assert_eq!(end["bytes"]["client_to_target"], 0);
            assert_eq!(end["bytes"]["target_to_client"], 3);
        }
        let mut completions: Vec<_> = requests.iter().filter(|event| event["event"] == "http_end").collect();
        completions.sort_by_key(|event| event["request_id"].as_u64().unwrap());
        assert_eq!(completions.len(), 2);
        for (event, (id, result)) in completions.iter().zip([(1, "http_error"), (2, "completed")]) {
            assert_eq!(event["request_id"], id);
            assert_eq!(event["status"], 200);
            assert_eq!(event["result"], result);
        }
    })
    .await
    .expect("HTTP/2 stream isolation deadline");
}
