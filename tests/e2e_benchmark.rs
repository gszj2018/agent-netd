use std::{fs, io::ErrorKind, net::SocketAddr, time::Duration};

use support::benchmark::Benchmark;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

mod support;

async fn address(server: &mut Benchmark) -> SocketAddr {
    loop {
        let text = server.diagnostics();
        assert!(server.child.try_wait().unwrap().is_none(), "server exited: {text}");
        if let Some(address) = text.strip_prefix("Listening on ").and_then(|s| s.strip_suffix('\n')) {
            return address.parse().unwrap();
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn check_stream(stream: &mut TcpStream) {
    let mut bytes = vec![0; 65544];
    stream.read_exact(&mut bytes).await.unwrap();
    for (index, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        assert_eq!(*word, ((index % 16384) as u32).to_le_bytes());
    }
}

async fn shutdown_and_drain(stream: &mut TcpStream) {
    stream.shutdown().await.unwrap();
    // A duplex peer may reset the connection while draining its final writes.
    if let Err(error) = tokio::io::copy(stream, &mut tokio::io::sink()).await {
        assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
    }
}

async fn wait_for_diagnostic(server: &mut Benchmark, expected: &str) {
    while !server.diagnostics().contains(expected) {
        assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
        sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_batch(server: &mut Benchmark, peers: &[SocketAddr]) {
    let labels: Vec<_> = peers.iter().map(|peer| format!(" {peer}] ")).collect();
    loop {
        let reports = fs::read_to_string(&server.stdout).unwrap();
        let lines: Vec<_> = reports.split_inclusive('\n').collect();
        for batch in lines.split_inclusive(|line| line.starts_with("[TOTAL] ")) {
            let Some((total, sessions)) = batch.split_last() else {
                continue;
            };
            if total.starts_with("[TOTAL] ")
                && total.ends_with('\n')
                && labels
                    .iter()
                    .all(|label| sessions.iter().any(|row| row.contains(label)))
            {
                assert!(
                    batch.iter().all(|row| row.contains("TX: ") && row.contains(" | RX: ")),
                    "{reports}"
                );
                return;
            }
        }
        assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
        sleep(Duration::from_millis(10)).await;
    }
}

async fn server_sessions() {
    let mut server = Benchmark::start(&["bench-server", "--listen", "127.0.0.1:0", "--send", "257"]);
    let address = address(&mut server).await;
    assert!(address.ip().is_loopback());
    let mut stream = TcpStream::connect(address).await.unwrap();
    check_stream(&mut stream).await;
    // Stop reading to exercise reporting while the server's send direction is backpressured.
    stream.write_all(&[0, 0, 0, 0, 1]).await.unwrap();
    let first_peer = stream.local_addr().unwrap();
    wait_for_batch(&mut server, &[first_peer]).await;

    // The server must stop its sender on a mismatch without waiting for the peer to close or drain.
    let mut corrupt = TcpStream::connect(address).await.unwrap();
    check_stream(&mut corrupt).await;
    let corrupt_peer = corrupt.local_addr().unwrap();
    corrupt.write_all(&[0, 0, 0, 0, 2]).await.unwrap();
    wait_for_diagnostic(
        &mut server,
        &format!("Connection failed: {corrupt_peer}: data mismatch at offset 4"),
    )
    .await;
    drop(corrupt);

    let mut aborted = TcpStream::connect(address).await.unwrap();
    check_stream(&mut aborted).await;
    let aborted_peer = aborted.local_addr().unwrap();
    aborted.set_zero_linger().unwrap();
    drop(aborted);
    wait_for_diagnostic(&mut server, &format!("Connection closed: {aborted_peer}")).await;

    // Accept a fresh session after both failures while the first is still backpressured.
    let mut second = TcpStream::connect(address).await.unwrap();
    let second_peer = second.local_addr().unwrap();
    check_stream(&mut second).await;
    second.write_all(&[0, 0, 0, 0, 1, 0, 0, 0, 2]).await.unwrap();
    shutdown_and_drain(&mut second).await;
    wait_for_diagnostic(&mut server, &format!("Connection closed: {second_peer}")).await;
    wait_for_batch(&mut server, &[first_peer, second_peer]).await;

    // Continue the original session at offset five.
    stream.write_all(&[0, 0, 0, 2, 0, 0, 0]).await.unwrap();
    shutdown_and_drain(&mut stream).await;
    wait_for_diagnostic(&mut server, &format!("Connection closed: {first_peer}")).await;
    assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
}

async fn direct_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let mut client = Benchmark::start(&["bench-client", "--target", &address, "--send", "4099"]);
    let (mut stream, _) = listener.accept().await.unwrap();
    check_stream(&mut stream).await;
    stream.write_all(&[0, 0, 0, 0, 1, 0, 0]).await.unwrap();
    shutdown_and_drain(&mut stream).await;
    assert!(client.wait().await.success(), "{}", client.diagnostics());
    let reports = fs::read_to_string(&client.stdout).unwrap();
    assert!(
        reports.starts_with("TX: ") && reports.contains(" | RX: ") && reports.contains("Gbit/s"),
        "{reports}"
    );

    let mut client = Benchmark::start(&["bench-client", "--target", &address, "--send", "4099"]);
    let (mut stream, _) = listener.accept().await.unwrap();
    // Wait for payload so the reset tests transfer, not connection establishment.
    check_stream(&mut stream).await;
    stream.set_zero_linger().unwrap();
    drop(stream);
    assert_eq!(client.wait().await.code(), Some(1), "{}", client.diagnostics());
    assert!(client.diagnostics().contains("could not run TCP benchmark"));
}

async fn proxied_client() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = proxy.local_addr().unwrap().to_string();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target.local_addr().unwrap();
    let mut client = Benchmark::start(&[
        "bench-client",
        "--target",
        &destination.to_string(),
        "--socks5",
        &address,
    ]);
    let (mut stream, _) = proxy.accept().await.unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
    assert_eq!(request[8..], destination.port().to_be_bytes());
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    assert!(client.wait().await.success(), "{}", client.diagnostics());
    let reports = fs::read_to_string(&client.stdout).unwrap();
    assert!(
        !reports.is_empty()
            && reports.lines().all(|line| {
                line.starts_with("RX: ")
                    && line.contains(" MiB/s")
                    && line.contains(" Gbit/s  total: ")
                    && line.ends_with(" GiB")
            }),
        "{reports}"
    );
}

#[tokio::test]
async fn tcp_benchmark_commands() {
    timeout(Duration::from_secs(20), async {
        server_sessions().await;
        direct_client().await;
        proxied_client().await;
    })
    .await
    .expect("benchmark command deadline");
}
