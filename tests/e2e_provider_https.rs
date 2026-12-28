use std::{
    convert::Infallible,
    fs,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Frame, Incoming},
    header,
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{CertifiedIssuer, KeyPair};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::client::TlsStream;

use support::{
    config::{path_value, set_io_optimizations, yaml_text},
    e2e::run_cli,
    provider::{connect_tls, connector, root_ca, tls_endpoint, tunnel, write_file},
    socks5::Server,
};

mod support;

type TestBody = UnsyncBoxBody<Bytes, Infallible>;

struct StreamingBody(mpsc::Receiver<Bytes>);

impl Body for StreamingBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|bytes| Ok(Frame::data(bytes))))
    }
}

fn full(value: &'static str) -> TestBody {
    Full::new(Bytes::from_static(value.as_bytes())).boxed_unsync()
}

async fn connect(
    server: &Server,
    domain: &'static str,
    port: u16,
    root: &Path,
    h2: bool,
) -> TlsStream<tokio::net::TcpStream> {
    connect_tls(server.connect().await, domain, port, root, h2).await
}

async fn check_downstream_close(server: &Server, domain: &'static str, port: u16, root: &Path, h2: bool) {
    // Leave the request head or HTTP/2 preface incomplete so Hyper is still reading when TCP closes.
    let prefix: &[u8] = if h2 {
        b"PRI * HTTP/2.0\r\n"
    } else {
        b"GET / HTTP/1.1\r\n"
    };
    let mut tls = connect(server, domain, port, root, h2).await;
    let address = tls.get_ref().0.local_addr().unwrap();
    tls.write_all(prefix).await.unwrap();
    tls.flush().await.unwrap();
    tls.get_mut().0.shutdown().await.unwrap(); // Skip TLS close_notify.
    server.wait_for_end(address, "connection_closed").await;

    if !h2 {
        // With close_notify, the same partial HTTP/1.1 request is an HTTP framing error, not a TLS read error.
        let mut tls = connect(server, domain, port, root, false).await;
        let address = tls.get_ref().0.local_addr().unwrap();
        tls.write_all(prefix).await.unwrap();
        tls.shutdown().await.unwrap();
        server.wait_for_end(address, "http_error").await;
    }
}

async fn reject_invalid_tls(server: &Server, root: &Path, port: u16, downstream: &CertifiedIssuer<'_, KeyPair>) {
    let stream = tunnel(server.connect().await, "localhost", port).await;
    let address = stream.local_addr().unwrap();
    let wrong_name = ServerName::try_from("wrong.example").unwrap();
    assert!(
        connector(root, &[b"http/1.1"])
            .connect(wrong_name, stream)
            .await
            .is_err()
    );
    server.wait_for_end(address, "tls_error").await;

    // The downstream signing authority is not an upstream trust anchor. Use a
    // separate local endpoint so this cannot reuse a previously verified socket.
    let untrusted = tls_endpoint("localhost", downstream, &[b"http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut tls = connect(server, "localhost", port, root, false).await;
    let request = format!(
        "GET / HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer placeholder\r\nConnection: close\r\n\r\n"
    );
    let client = async {
        tls.write_all(request.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut status = [0; 12];
        tls.read_exact(&mut status).await.unwrap();
        assert_eq!(&status, b"HTTP/1.1 502");
    };
    let target = async {
        let (socket, _) = listener.accept().await.unwrap();
        assert!(untrusted.accept(socket).await.is_err());
    };
    tokio::join!(client, target);
}

#[cfg(windows)]
#[tokio::test]
async fn rio_reserves_both_pairs_before_connect_success_and_recovers_after_pressure() {
    timeout(Duration::from_secs(30), async {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let ca = root_ca("Test Admission Root");
        write_file(&root, "downstream.crt", &ca.pem());
        write_file(&root, "downstream.key", &ca.key().serialize_pem());
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let server = Server::start(&root, |main, policy| {
            main["optimize"]["io"]["enabled"] = yaml_serde::from_str("[rio]").unwrap();
            main["optimize"]["io"]["rio"]["max_buffers"] = 6.into();
            main["optimize"]["io"]["rio"]["low_watermark"] = 6.into();
            main["provider_auth"]["ca"]["cert_file"] = path_value(&root.join("downstream.crt"));
            main["provider_auth"]["ca"]["key_file"] = path_value(&root.join("downstream.key"));
            policy["acl"]["default"] = "allow".into();
            policy["provider_auth"]["targets"]["localhost"] =
                yaml_serde::from_str("auth: {kind: bearer}\nmapping: {}").unwrap();
        })
        .await;
        let exercise = async {
            // Withhold ClientHello. Four blocks are already committed to this tunnel, leaving only an ordinary pair.
            let first = tunnel(server.connect().await, "localhost", port).await;
            let address = first.local_addr().unwrap();
            let mut rejected = server.connect().await;
            support::provider::expect_connect(&mut rejected, "localhost", port, 1).await;
            rejected.shutdown().await.unwrap();
            assert_eq!(rejected.read(&mut [0]).await.unwrap(), 0);
            let end = server
                .wait_for_end(rejected.local_addr().unwrap(), "resource_limit")
                .await;
            let events: Vec<_> = server
                .records()
                .into_iter()
                .filter(|event| event["session_id"] == end["session_id"])
                .map(|event| event["event"].clone())
                .collect();
            assert_eq!(events, ["decision", "end"]);

            // End is not a native retirement barrier. Finish both TCP directions before reusing the small pool.
            let mut tls = connector(&root, &[b"http/1.1"])
                .connect("localhost".try_into().unwrap(), first)
                .await
                .unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
            tls.shutdown().await.unwrap();
            let (mut tcp, _) = tls.into_inner();
            tokio::io::copy(&mut tcp, &mut tokio::io::sink()).await.unwrap();
            server.wait_for_end(address, "http_error").await;
            let mut next = connect(&server, "localhost", port, &root, false).await;
            let address = next.get_ref().0.local_addr().unwrap();
            next.shutdown().await.unwrap();
            server.wait_for_end(address, "completed").await;
        };
        tokio::select! {
            biased;
            result = upstream.accept() => panic!("unexpected Provider connection: {result:?}"),
            () = exercise => {}
        }
    })
    .await
    .unwrap();
}

fn secrets(key: &str) -> String {
    format!(
        "api_keys: {{demo: {{value: {key}}}}}\nupstream_auths: {{mock: {{username: fixtureuser, password: fixturepass}}}}\n"
    )
}

fn configure_provider_files(main: &mut yaml_serde::Value, root: &Path) {
    main["provider_auth"]["ca"]["cert_file"] = path_value(&root.join("downstream.crt"));
    main["provider_auth"]["ca"]["key_file"] = path_value(&root.join("downstream.key"));
    main["provider_auth"]["upstream_ca_file"] = path_value(&root.join("upstream.crt"));
    main["secrets"]["file"] = path_value(&root.join("secrets.yaml"));
}

async fn accept_authenticated_socks(tcp: &mut TcpStream, domain: &str, port: u16) {
    let mut greeting = [0; 3];
    tcp.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 2]);
    tcp.write_all(&[5, 2]).await.unwrap();
    let expected = b"\x01\x0bfixtureuser\x0bfixturepass";
    let mut auth = [0; 25];
    tcp.read_exact(&mut auth).await.unwrap();
    assert_eq!(&auth, expected);
    tcp.write_all(&[1, 0]).await.unwrap();
    let mut request = vec![0; 7 + domain.len()];
    tcp.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..5], &[5, 1, 0, 3, domain.len() as u8]);
    assert_eq!(&request[5..5 + domain.len()], domain.as_bytes());
    assert_eq!(&request[5 + domain.len()..], &port.to_be_bytes());
    tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
}

async fn check_h2_opt_in(via_socks: bool) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let downstream = root_ca("Test Downstream Root CA");
    let upstream = root_ca("Test Upstream Root CA");
    write_file(&root, "downstream.crt", &downstream.pem());
    write_file(&root, "downstream.key", &downstream.key().serialize_pem());
    write_file(&root, "upstream.crt", &upstream.pem());
    write_file(&root, "secrets.yaml", &secrets("old-key"));
    let domain = if via_socks { "api.example.com" } else { "localhost" };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc = reservation.local_addr().unwrap().to_string();
    let mut server = Server::start_with_args(
        &root,
        |main, policy| {
            drop(reservation);
            configure_provider_files(main, &root);
            policy["acl"]["default"] = "allow".into();
            policy["provider_auth"]["targets"][domain] =
                yaml_serde::from_str("auth: {kind: bearer}\nmapping: {placeholder: demo}").unwrap();
            // Exercise omission on the direct route and explicit opt-out on the authenticated route.
            if via_socks {
                main["provider_auth"]["h2"] = false.into();
                policy["upstream"]["socks"] = format!("127.0.0.1:{port}").into();
                policy["upstream"]["auth"] = "mock".into();
            }
        },
        &["--rpc-tcp", &rpc],
    )
    .await;

    let name = ServerName::try_from(domain).unwrap();
    let reject_h2 = async {
        let tcp = tunnel(server.connect().await, domain, port).await;
        let address = tcp.local_addr().unwrap();
        assert!(connector(&root, &[b"h2"]).connect(name.clone(), tcp).await.is_err());
        server.wait_for_end(address, "tls_error").await;
    };
    tokio::select! {
        biased;
        result = listener.accept() => panic!("unexpected upstream for rejected handshake: {result:?}"),
        () = reject_h2 => {}
    }

    let protocols: &[&[u8]] = &[b"h2", b"http/1.1"];
    let acceptor = tls_endpoint(domain, &upstream, protocols);
    let open = async |server: &Server| {
        let tcp = tunnel(server.connect().await, domain, port).await;
        connector(&root, protocols).connect(name.clone(), tcp).await.unwrap()
    };
    let exchange = async |tls: TlsStream<TcpStream>, h2: bool, key: &'static str| {
        let expected = if h2 { b"h2".as_slice() } else { b"http/1.1" };
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(expected));
        let target = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            if via_socks {
                accept_authenticated_socks(&mut tcp, domain, port).await;
            }
            let tls = acceptor.accept(tcp).await.unwrap();
            let alpn = tls.get_ref().1.alpn_protocol();
            if h2 {
                assert_eq!(alpn, Some(expected));
            } else {
                assert!(alpn.is_none_or(|protocol| protocol == b"http/1.1"));
            }
            let service = service_fn(|request: Request<Incoming>| async move {
                let version = if h2 {
                    hyper::Version::HTTP_2
                } else {
                    hyper::Version::HTTP_11
                };
                assert_eq!(request.version(), version);
                assert_eq!(request.headers()[header::AUTHORIZATION], format!("Bearer {key}"));
                Ok::<_, Infallible>(Response::new(full("verified")))
            });
            if h2 {
                http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await
            } else {
                http1::Builder::new().serve_connection(TokioIo::new(tls), service).await
            }
        };
        let client = async {
            let mut tasks = JoinSet::new();
            let authority = format!("{domain}:{port}");
            let builder = Request::builder().header(header::AUTHORIZATION, "Bearer placeholder");
            let response = if h2 {
                let (mut sender, connection) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                        .await
                        .unwrap();
                tasks.spawn(connection);
                sender
                    .send_request(builder.uri(format!("https://{authority}/")).body(full("")).unwrap())
                    .await
                    .unwrap()
            } else {
                let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
                tasks.spawn(connection);
                sender
                    .send_request(builder.header(header::HOST, authority).body(full("")).unwrap())
                    .await
                    .unwrap()
            };
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                b"verified".as_slice()
            );
        };
        // The upstream may close after sending its response but before the client finishes reading it.
        tokio::pin!(client);
        tokio::select! {
            () = &mut client => {}
            _ = target => client.await,
        }
    };

    let original = open(&server).await;
    let mut main: yaml_serde::Value =
        yaml_serde::from_str(&fs::read_to_string(root.join("config.yaml")).unwrap()).unwrap();
    main["provider_auth"]["h2"] = true.into();
    write_file(&root, "config.yaml", &yaml_text(&main));
    write_file(&root, "secrets.yaml", &secrets("new-key"));
    let output = run_cli(&root, &["reload", "--rpc-tcp", &rpc]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).contains("generation 2"));
    exchange(original, false, "old-key").await;
    exchange(open(&server).await, false, "new-key").await;
    server.stop_on_unix().await;
    drop(server);

    // Restart with the edited configuration, reserving a fresh listen address for the child.
    let saved_policy = fs::read_to_string(root.join("policy.yaml")).unwrap();
    let mut server = Server::start(&root, |new_main, policy| {
        main["server"]["listen"] = new_main["server"]["listen"].clone();
        *new_main = main;
        *policy = yaml_serde::from_str(&saved_policy).unwrap();
    })
    .await;
    exchange(open(&server).await, true, "new-key").await;
    server.stop_on_unix().await;
}

#[tokio::test]
async fn provider_h2_requires_opt_in_and_restart() {
    for via_socks in [false, true] {
        timeout(Duration::from_secs(45), check_h2_opt_in(via_socks))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn provider_https_service() {
    timeout(Duration::from_secs(150), async {
        let cases = [(false, false), (false, true), (true, false), (true, true)];
        let modes = [true].into_iter().chain(cfg!(windows).then_some(false));
        let matrix = modes.flat_map(|mode| cases.map(|case| (mode, false, case)));
        #[cfg(windows)]
        let matrix = matrix.chain([(true, true, (false, false)), (true, true, (true, false))]);
        for (optimize, limited, (downstream_h2, upstream_h2)) in matrix {
            let via_socks = downstream_h2;
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let downstream = root_ca("Test Downstream Root CA");
            let upstream = root_ca("Test Upstream Root CA");
            write_file(&root, "downstream.crt", &downstream.pem());
            write_file(&root, "downstream.key", &downstream.key().serialize_pem());
            write_file(&root, "upstream.crt", &upstream.pem());
            write_file(&root, "secrets.yaml", &secrets("fictional-api-key"));
            let domain = if via_socks { "api.example.com" } else { "localhost" };
            let expected = if upstream_h2 { b"h2".as_slice() } else { b"http/1.1" };
            let acceptor = tls_endpoint(domain, &upstream, &[expected]);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let socks_port = if via_socks { Some(port) } else { None };
            let (seen, mut requests) = mpsc::channel(16);
            let (send_stream, stream_receiver) = mpsc::channel(2);
            let stream_receiver = Arc::new(tokio::sync::Mutex::new(Some(stream_receiver)));
            let mut upstream_tasks = JoinSet::new();
            upstream_tasks.spawn(async move {
                let mut connections = JoinSet::new();
                let mut next_connection_id = 0u64;
                loop {
                    let (mut tcp, _) = listener.accept().await.unwrap();
                    next_connection_id += 1;
                    let connection_id = next_connection_id;
                    let acceptor = acceptor.clone();
                    let seen = seen.clone();
                    let stream_receiver = stream_receiver.clone();
                    connections.spawn(async move {
                        if via_socks {
                            accept_authenticated_socks(&mut tcp, domain, port).await;
                        }
                        let tls = acceptor.accept(tcp).await.unwrap();
                        assert_eq!(tls.get_ref().1.server_name(), Some(domain));
                        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(expected));
                        let service = service_fn(move |request: Request<Incoming>| {
                            let seen = seen.clone();
                            let stream_receiver = stream_receiver.clone();
                            async move {
                                let path = request.uri().path().to_owned();
                                let authority = format!("{domain}:{port}");
                                if upstream_h2 {
                                    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
                                    assert!(!request.headers().contains_key(header::HOST));
                                } else {
                                    assert_eq!(request.headers()[header::HOST], authority);
                                }
                                let credential = request
                                    .headers()
                                    .get(if via_socks { "x-api-key" } else { "authorization" })
                                    .map(|value| value.to_str().unwrap().to_owned());
                                assert!(!request.headers().contains_key(header::PROXY_AUTHORIZATION));
                                let bytes = request.into_body().collect().await.unwrap().to_bytes();
                                seen.send((connection_id, (path.clone(), credential, bytes)))
                                    .await
                                    .unwrap();
                                let response = if path == "/stream" {
                                    Response::builder()
                                        .header(header::CONTENT_TYPE, "text/event-stream")
                                        .body(
                                            StreamingBody(stream_receiver.lock().await.take().unwrap()).boxed_unsync(),
                                        )
                                        .unwrap()
                                } else {
                                    Response::builder()
                                        .status(StatusCode::ACCEPTED)
                                        .body(full("response"))
                                        .unwrap()
                                };
                                Ok::<_, Infallible>(response)
                            }
                        });
                        if upstream_h2 {
                            let _ = http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), service)
                                .await;
                        } else {
                            let _ = http1::Builder::new().serve_connection(TokioIo::new(tls), service).await;
                        }
                    });
                }
            });
            let rpc_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let rpc = rpc_reservation.local_addr().unwrap().to_string();
            let server = Server::start_with_args(
                &root,
                |main, policy| {
                    drop(rpc_reservation);
                    set_io_optimizations(main, optimize);
                    main["provider_auth"]["h2"] = true.into();
                    if limited {
                        // Two active TLS downstreams consume all eight blocks, even below the watermark.
                        main["optimize"]["io"]["rio"]["max_buffers"] = 8.into();
                        main["optimize"]["io"]["rio"]["low_watermark"] = 8.into();
                    }
                    configure_provider_files(main, &root);
                    main["logging"]["error"]["level"] = "trace".into();
                    policy["acl"]["default"] = "allow".into();
                    if let Some(port) = socks_port {
                        policy["upstream"]["socks"] = format!("127.0.0.1:{port}").into();
                        policy["upstream"]["auth"] = "mock".into();
                    }
                    policy["provider_auth"]["targets"][domain] = yaml_serde::from_str(if via_socks {
                        "auth: {kind: header, header: x-api-key}\nmapping: {placeholder: demo}"
                    } else {
                        "auth: {kind: bearer}\nmapping: {placeholder: demo}"
                    })
                    .unwrap();
                },
                &["--rpc-tcp", &rpc],
            )
            .await;
            let tls = connect(&server, domain, port, &root, downstream_h2).await;
            let mut client_tasks = JoinSet::new();
            let mut second_h1_client = None;
            let authority = format!("{domain}:{port}");
            let request = |path: &str, credential: Option<&str>| {
                let mut builder = Request::builder().method(Method::POST).uri(if downstream_h2 {
                    format!("https://{authority}{path}")
                } else {
                    path.to_owned()
                });
                if !downstream_h2 {
                    builder = builder.header(header::HOST, format!("{}.:{port}", domain.to_ascii_uppercase()));
                }
                if let Some(value) = credential {
                    builder = builder.header(if via_socks { "x-api-key" } else { "authorization" }, value);
                }
                builder.body(Full::new(Bytes::from_static(b"payload"))).unwrap()
            };
            if downstream_h2 {
                let (mut sender, connection) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                        .await
                        .unwrap();
                client_tasks.spawn(async move {
                    let _ = connection.await;
                });
                send_stream.send(Bytes::from_static(b"data: first\n\n")).await.unwrap();
                let response = sender
                    .send_request(request("/stream", Some("placeholder")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let mut body = response.into_body();
                let mut first = Vec::new();
                while first.len() < b"data: first\n\n".len() {
                    first.extend(body.frame().await.unwrap().unwrap().into_data().unwrap());
                }
                assert_eq!(first, b"data: first\n\n");
                // Commit new credentials while an HTTP/2 SSE stream is active.
                write_file(&root, "secrets.yaml", &secrets("fictional-new-key"));
                let output = run_cli(&root, &["reload", "--rpc-tcp", &rpc]);
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                assert!(String::from_utf8_lossy(&output.stdout).contains("generation 2"));
                // With SSE still active, an HTTP/1.1 upstream needs another socket even at the pool limit.
                let second = connect(&server, domain, port, &root, true).await;
                let response = sender
                    .send_request(request("/old-session", Some("placeholder")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    b"response".as_slice()
                );
                let (mut second_sender, connection) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(second))
                        .await
                        .unwrap();
                client_tasks.spawn(async move {
                    let _ = connection.await;
                });
                let response = second_sender
                    .send_request(request("/new-session", Some("placeholder")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    b"response".as_slice()
                );
                let response = sender.send_request(request("/plain", None)).await.unwrap();
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    b"response".as_slice()
                );
                send_stream.send(Bytes::from_static(b"data: last\n\n")).await.unwrap();
                drop(send_stream);
                assert_eq!(body.collect().await.unwrap().to_bytes(), b"data: last\n\n".as_slice());
                let response = sender.send_request(request("/denied", Some("unknown"))).await.unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert_eq!(
                    requests.recv().await.unwrap().1,
                    (
                        "/stream".into(),
                        Some("fictional-api-key".into()),
                        Bytes::from_static(b"payload")
                    )
                );
                for (path, credential) in [
                    ("/old-session", Some("fictional-api-key")),
                    ("/new-session", Some("fictional-new-key")),
                    ("/plain", None),
                ] {
                    assert_eq!(
                        requests.recv().await.unwrap().1,
                        (
                            path.into(),
                            credential.map(str::to_owned),
                            Bytes::from_static(b"payload")
                        )
                    );
                }
            } else {
                let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
                client_tasks.spawn(async move {
                    let _ = connection.await;
                });
                let mut first_session_connections = Vec::new();
                for (value, expected) in [
                    (Some("Bearer placeholder"), Some("Bearer fictional-api-key")),
                    (None, None),
                ] {
                    sender.ready().await.unwrap();
                    let response = sender.send_request(request("/plain", value)).await.unwrap();
                    assert_eq!(response.status(), StatusCode::ACCEPTED);
                    assert_eq!(
                        response.into_body().collect().await.unwrap().to_bytes(),
                        b"response".as_slice()
                    );
                    let (connection_id, observed) = requests.recv().await.unwrap();
                    first_session_connections.push(connection_id);
                    assert_eq!(
                        observed,
                        (
                            "/plain".into(),
                            expected.map(str::to_owned),
                            Bytes::from_static(b"payload")
                        )
                    );
                }
                sender.ready().await.unwrap();
                let mut mismatch =
                    request("/wrong-authority", Some("Bearer placeholder")).map(|_| Full::new(Bytes::new()));
                mismatch
                    .headers_mut()
                    .insert(header::HOST, "wrong.example".parse().unwrap());
                let response = sender.send_request(mismatch).await.unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                response.into_body().collect().await.unwrap();
                sender.ready().await.unwrap();
                let response = sender
                    .send_request(request("/denied", Some("Bearer unknown")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);

                // A second SOCKS5 session must not use the first session's
                // upstream TCP connection, even while the first is alive.
                let second = connect(&server, domain, port, &root, false).await;
                second_h1_client = Some(second.get_ref().0.local_addr().unwrap().to_string());
                let (mut second_sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(second))
                    .await
                    .unwrap();
                client_tasks.spawn(async move {
                    let _ = connection.await;
                });
                let response = second_sender
                    .send_request(request("/second-session", None))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    b"response".as_slice()
                );
                let (connection_id, observed) = requests.recv().await.unwrap();
                assert!(!first_session_connections.contains(&connection_id));
                assert_eq!(
                    observed,
                    ("/second-session".into(), None, Bytes::from_static(b"payload"))
                );
                drop(sender);
                drop(second_sender);
            }
            assert!(requests.try_recv().is_err());
            client_tasks.shutdown().await;
            timeout(Duration::from_secs(5), async {
                loop {
                    let records = server.records();
                    let (sessions, requests) = (2, 5);
                    if records.iter().filter(|record| record["event"] == "end").count() == sessions {
                        assert_eq!(
                            records.iter().filter(|r| r["event"] == "http_decision").count(),
                            requests
                        );
                        assert_eq!(records.iter().filter(|r| r["event"] == "http_end").count(), requests);
                        if let Some(client) = &second_h1_client {
                            let end = records
                                .iter()
                                .find(|r| r["event"] == "end" && r["client"] == *client)
                                .expect("missing end for the second HTTP/1.1 session");
                            if end["result"] == "completed" {
                                assert_eq!(end["bytes"]["client_to_target"], b"payload".len());
                                assert_eq!(end["bytes"]["target_to_client"], b"response".len());
                            } else {
                                assert_eq!(end["result"], "connection_closed");
                            }
                        }
                        for (index, record) in records.iter().enumerate().filter(|(_, r)| r["event"] == "end") {
                            assert!(
                                !records[index + 1..]
                                    .iter()
                                    .any(|r| r["session_id"] == record["session_id"])
                            );
                        }
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            check_downstream_close(&server, domain, port, &root, downstream_h2).await;
            if !via_socks {
                reject_invalid_tls(&server, &root, port, &downstream).await;
            }
            #[cfg(unix)]
            let server = {
                let mut server = server;
                let idle = connect(&server, domain, port, &root, downstream_h2).await;
                let address = idle.get_ref().0.local_addr().unwrap();
                server.stop_on_unix().await;
                server.wait_for_end(address, "shutdown").await;
                server
            };
            let backend = if cfg!(windows) && optimize { "RIO" } else { "Tokio" };
            let diagnostics = fs::read_to_string(&server.stderr).unwrap();
            assert!(diagnostics.contains(&format!("TLS established over {backend}")));
            for path in [&server.stdout, &server.stderr] {
                let text = fs::read_to_string(path).unwrap();
                assert!(!text.contains("fictional-api-key"));
                assert!(!text.contains("fictional-new-key"));
                assert!(!text.contains("placeholder"));
                assert!(!text.contains("fixturepass"));
            }
            upstream_tasks.shutdown().await;
        }
    })
    .await
    .unwrap();
}
