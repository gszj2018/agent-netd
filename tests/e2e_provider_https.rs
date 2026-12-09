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
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

use support::{config::path_value, e2e::run_cli, socks5::Server};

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

fn root_ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn write_file(root: &Path, name: &str, content: &str) {
    let path = root.join(name);
    fs::write(&path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

async fn connect(
    server: &Server,
    domain: &'static str,
    port: u16,
    root: &Path,
    h2: bool,
) -> TlsStream<tokio::net::TcpStream> {
    let mut stream = server.connect().await;
    let mut request = vec![5, 1, 0, 5, 1, 0, 3, domain.len() as u8];
    request.extend(domain.as_bytes());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 12];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(root.join("downstream.crt")).unwrap())
        .unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![if h2 { b"h2".to_vec() } else { b"http/1.1".to_vec() }];
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(domain).unwrap(), stream)
        .await
        .unwrap()
}

#[tokio::test]
async fn provider_https_service() {
    timeout(Duration::from_secs(30), async {
        for (downstream_h2, upstream_h2, via_socks) in [(false, true, false), (true, false, true)] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let downstream = root_ca("Test Downstream Root CA");
            let upstream = root_ca("Test Upstream Root CA");
            write_file(&root, "downstream.crt", &downstream.pem());
            write_file(&root, "downstream.key", &downstream.key().serialize_pem());
            write_file(&root, "upstream.crt", &upstream.pem());
            write_file(
                &root,
                "secrets.yaml",
                "api_keys: {demo: {value: fictional-api-key}}\nupstream_auths: {}\n",
            );
            let domain = if via_socks { "api.example.com" } else { "localhost" };
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, domain);
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            params.use_authority_key_identifier_extension = true;
            let cert = params.signed_by(&key, &upstream).unwrap();
            let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .unwrap();
            tls.alpn_protocols = vec![if upstream_h2 {
                b"h2".to_vec()
            } else {
                b"http/1.1".to_vec()
            }];
            let acceptor = TlsAcceptor::from(Arc::new(tls));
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
                            let mut greeting = [0; 3];
                            tcp.read_exact(&mut greeting).await.unwrap();
                            assert_eq!(greeting, [5, 1, 0]);
                            tcp.write_all(&[5, 0]).await.unwrap();
                            let mut request = vec![0; 7 + domain.len()];
                            tcp.read_exact(&mut request).await.unwrap();
                            assert_eq!(&request[..5], &[5, 1, 0, 3, domain.len() as u8]);
                            assert_eq!(&request[5..5 + domain.len()], domain.as_bytes());
                            assert_eq!(&request[5 + domain.len()..], &port.to_be_bytes());
                            tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                        }
                        let tls = acceptor.accept(tcp).await.unwrap();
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
                    main["provider_auth"]["ca"]["cert_file"] = path_value(&root.join("downstream.crt"));
                    main["provider_auth"]["ca"]["key_file"] = path_value(&root.join("downstream.key"));
                    main["provider_auth"]["upstream_ca_file"] = path_value(&root.join("upstream.crt"));
                    main["secrets"]["file"] = path_value(&root.join("secrets.yaml"));
                    main["logging"]["error"]["level"] = "trace".into();
                    policy["acl"]["default"] = "allow".into();
                    if let Some(port) = socks_port {
                        policy["upstream"]["socks"] = format!("127.0.0.1:{port}").into();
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
                assert_eq!(
                    body.frame().await.unwrap().unwrap().into_data().unwrap(),
                    b"data: first\n\n".as_slice()
                );
                // Commit new credentials while an HTTP/2 SSE stream is active.
                write_file(
                    &root,
                    "secrets.yaml",
                    "api_keys: {demo: {value: fictional-new-key}}\nupstream_auths: {}\n",
                );
                let output = run_cli(&root, &["reload", "--rpc-tcp", &rpc]);
                assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
                assert!(String::from_utf8_lossy(&output.stdout).contains("generation 2"));
                let response = sender
                    .send_request(request("/old-session", Some("placeholder")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    b"response".as_slice()
                );
                let second = connect(&server, domain, port, &root, true).await;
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
                let response = sender
                    .send_request(request("/denied", Some("Bearer unknown")))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN);

                // A second SOCKS5 session must not use the first session's
                // upstream TCP connection, even while the first is alive.
                let second = connect(&server, domain, port, &root, false).await;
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
                    let (sessions, requests) = if downstream_h2 { (2, 5) } else { (2, 4) };
                    if records.iter().filter(|record| record["event"] == "end").count() == sessions {
                        assert_eq!(
                            records.iter().filter(|r| r["event"] == "http_decision").count(),
                            requests
                        );
                        assert_eq!(records.iter().filter(|r| r["event"] == "http_end").count(), requests);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            for path in [&server.stdout, &server.stderr] {
                let text = fs::read_to_string(path).unwrap();
                assert!(!text.contains("fictional-api-key"));
                assert!(!text.contains("fictional-new-key"));
                assert!(!text.contains("placeholder"));
            }
            upstream_tasks.shutdown().await;
        }
    })
    .await
    .unwrap();
}
