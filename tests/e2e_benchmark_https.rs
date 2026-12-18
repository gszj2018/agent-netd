use std::{fs, net::SocketAddr, time::Duration};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response, StatusCode, Version,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};

use support::{benchmark::Benchmark, provider::connector};

mod support;

const DOMAIN: &str = "bench.example.test";
const SIZE: usize = 131077;
const ARGS: &[&str] = &[
    "bench-https-server",
    "--listen",
    "127.0.0.1:0",
    "--domain",
    DOMAIN,
    "--size",
];

async fn ready(server: &mut Benchmark) -> SocketAddr {
    loop {
        let output = fs::read_to_string(&server.stdout).unwrap();
        assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
        if output.ends_with("/benchmark.bin\n") {
            let mut lines = output.lines();
            let address: SocketAddr = lines
                .next()
                .unwrap()
                .strip_prefix("HTTPS benchmark server is listening on ")
                .unwrap()
                .strip_suffix('.')
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(address.ip(), std::net::Ipv4Addr::LOCALHOST);
            let port = address.port();
            assert_ne!(port, 0);
            assert_eq!(lines.next(), Some("To test the download from this machine, run:"));
            assert_eq!(
                lines.next().unwrap(),
                format!("curl --out-null -k --resolve {DOMAIN}:{port}:127.0.0.1 https://{DOMAIN}:{port}/benchmark.bin")
            );
            return address;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn connect(
    address: SocketAddr,
    client: &TlsConnector,
    domain: &'static str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await.unwrap();
    client.connect(ServerName::try_from(domain).unwrap(), tcp).await
}

async fn check_download(response: Response<Incoming>, version: Version) {
    assert_eq!(response.version(), version);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], SIZE.to_string());
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/octet-stream");
    let mut body = response.into_body();
    let mut offset = 0;
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        assert!(offset + data.len() <= SIZE);
        for &byte in &data {
            let word = ((offset / 4) % 16384) as u32;
            assert_eq!(byte, word.to_le_bytes()[offset % 4], "byte {offset}");
            offset += 1;
        }
    }
    assert_eq!(offset, SIZE);
}

async fn http1_download(address: SocketAddr, client: &TlsConnector) {
    let tls = connect(address, client, DOMAIN).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
    let (mut sender, connection) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(connection);
    for (method, path, status) in [
        ("GET", "/other", StatusCode::NOT_FOUND),
        ("POST", "/benchmark.bin", StatusCode::METHOD_NOT_ALLOWED),
        ("GET", "/benchmark.bin?test=1", StatusCode::OK),
        ("GET", "/benchmark.bin", StatusCode::OK),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, format!("{DOMAIN}:{}", address.port()))
            .body(Empty::<Bytes>::new())
            .unwrap();
        sender.ready().await.unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            check_download(response, Version::HTTP_11).await;
        } else {
            if status == StatusCode::METHOD_NOT_ALLOWED {
                assert_eq!(response.headers()[header::ALLOW], "GET");
            }
            assert!(response.into_body().collect().await.unwrap().to_bytes().is_empty());
        }
    }
    tasks.shutdown().await;
}

async fn http2_download(address: SocketAddr, client: &TlsConnector) {
    let tls = connect(address, client, DOMAIN).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(connection);
    let download = async |mut sender: http2::SendRequest<Empty<Bytes>>| {
        let request = Request::get(format!("https://{DOMAIN}:{}/benchmark.bin", address.port()))
            .body(Empty::new())
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        check_download(response, Version::HTTP_2).await;
    };
    tokio::join!(download(sender.clone()), download(sender));
    tasks.shutdown().await;
}

async fn start(size: &str, options: &[&str]) -> (Benchmark, SocketAddr) {
    let root = tempfile::tempdir().unwrap();
    let ca = root.path().join("downstream.crt");
    fs::write(&ca, [b'x'; 8192]).unwrap();
    let mut args = ARGS.to_vec();
    args.extend([size, "--ca-cert", "downstream.crt"]);
    args.extend_from_slice(options);
    let mut server = Benchmark::start_in(root, &args);
    let address = ready(&mut server).await;
    let pem = fs::read_to_string(ca).unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"));
    assert_eq!(pem.matches("-----BEGIN ").count(), 1);
    (server, address)
}

async fn interrupted_download() {
    let (server, address) = start("17179869184", &["--optimize"]).await;
    let client = connector(server.root.path(), &[b"http/1.1"]);
    // A stalled reader must not block another connection, nor prevent a later download after cancellation.
    for _ in 0..2 {
        let tls = connect(address, &client, DOMAIN).await.unwrap();
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls)).await.unwrap();
        let mut tasks = JoinSet::new();
        tasks.spawn(connection);
        let request = Request::get("/benchmark.bin")
            .header(header::HOST, format!("{DOMAIN}:{}", address.port()))
            .body(Empty::<Bytes>::new())
            .unwrap();
        let mut response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "17179869184");
        let first = response.body_mut().frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(!first.is_empty());
        let _other = connect(address, &client, DOMAIN).await.unwrap();
        tasks.shutdown().await;
    }
}

#[tokio::test]
async fn https_benchmark_command() {
    timeout(Duration::from_secs(45), async {
        let mut args = ARGS.to_vec();
        args.push("1");
        let mut no_export = Benchmark::start(&args);
        ready(&mut no_export).await;
        // Only the two files opened by the capture fixture should exist.
        assert_eq!(fs::read_dir(no_export.root.path()).unwrap().count(), 2);
        drop(no_export);
        args.extend(["--ca-cert", "missing/ca.pem"]);
        let mut failed = Benchmark::start(&args);
        assert_eq!(failed.wait().await.code(), Some(1));
        assert!(failed.diagnostics().contains("write benchmark CA certificate"));
        assert!(fs::read(&failed.stdout).unwrap().is_empty());

        let (server, address) = start(&SIZE.to_string(), &[]).await;
        let root = server.root.path();
        let both = connector(root, &[b"h2", b"http/1.1"]);
        assert!(connect(address, &connector(root, &[b"h2"]), DOMAIN).await.is_err());
        assert!(connect(address, &both, "wrong.example.test").await.is_err());
        http1_download(address, &both).await;
        drop(server);

        for options in [&["--h2"][..], &["--h2", "--optimize"]] {
            let (server, address) = start(&SIZE.to_string(), options).await;
            // The previous process's root must not authenticate this new instance.
            assert!(connect(address, &both, DOMAIN).await.is_err());
            let root = server.root.path();
            http2_download(address, &connector(root, &[b"h2", b"http/1.1"])).await;
            http1_download(address, &connector(root, &[b"http/1.1"])).await;
            #[cfg(unix)]
            {
                use rustix::process::{Pid, Signal, kill_process};
                let mut server = server;
                let _idle = TcpStream::connect(address).await.unwrap();
                assert!(server.child.try_wait().unwrap().is_none());
                let pid = Pid::from_raw(server.child.id().try_into().unwrap()).unwrap();
                kill_process(pid, Signal::TERM).unwrap();
                assert!(server.wait().await.success(), "{}", server.diagnostics());
            }
        }
        interrupted_download().await;
    })
    .await
    .expect("HTTPS benchmark command deadline");
}
