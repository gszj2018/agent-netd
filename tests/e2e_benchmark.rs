use std::{
    fs::{self, File},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};

use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

struct Benchmark {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    _root: TempDir,
}

impl Benchmark {
    fn start(args: &[&str]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let stdout = root.path().join("stdout");
        let stderr = root.path().join("stderr");
        let child = Command::new(env!("CARGO_BIN_EXE_agent-netd"))
            .current_dir(root.path())
            .args(args)
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
            stdout,
            stderr,
            _root: root,
        }
    }

    fn diagnostics(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap()
    }

    async fn address(&mut self) -> SocketAddr {
        loop {
            let text = self.diagnostics();
            assert!(self.child.try_wait().unwrap().is_none(), "server exited: {text}");
            if let Some(address) = text.strip_prefix("Listening on ").and_then(|s| s.strip_suffix('\n')) {
                return address.parse().unwrap();
            }
            sleep(Duration::from_millis(10)).await;
        }
    }

    async fn wait(&mut self) -> ExitStatus {
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Benchmark {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

async fn check_stream(stream: &mut TcpStream) {
    let mut bytes = vec![0; 65544];
    stream.read_exact(&mut bytes).await.unwrap();
    for (index, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        assert_eq!(*word, ((index % 16384) as u32).to_le_bytes());
    }
}

async fn server_sessions() {
    let mut server = Benchmark::start(&["bench-server", "--listen", "127.0.0.1:0", "--send", "257"]);
    let address = server.address().await;
    assert!(address.ip().is_loopback());
    let mut stream = TcpStream::connect(address).await.unwrap();
    check_stream(&mut stream).await;
    // Stop reading to exercise reporting while the server's send direction is backpressured.
    stream.write_all(&[0, 0, 0, 0, 1]).await.unwrap();
    while !fs::read_to_string(&server.stdout).unwrap().contains("MiB/s") {
        assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
        sleep(Duration::from_millis(10)).await;
    }
    let first_peer = stream.local_addr().unwrap();

    // A second connection must make progress before the backpressured first connection closes.
    let mut second = TcpStream::connect(address).await.unwrap();
    let second_peer = second.local_addr().unwrap();
    check_stream(&mut second).await;
    second.write_all(&[0, 0, 0, 0, 1, 0, 0, 0, 2]).await.unwrap();
    second.shutdown().await.unwrap();
    tokio::io::copy(&mut second, &mut tokio::io::sink()).await.unwrap();

    let mut aborted = TcpStream::connect(address).await.unwrap();
    check_stream(&mut aborted).await;
    let aborted_peer = aborted.local_addr().unwrap();
    aborted.set_zero_linger().unwrap();
    drop(aborted);
    let closed = format!("Connection closed: {aborted_peer}");
    while !server.diagnostics().contains(&closed) {
        assert!(server.child.try_wait().unwrap().is_none(), "{}", server.diagnostics());
        sleep(Duration::from_millis(10)).await;
    }

    // Continue at offset five after both EOF and reset on other connections.
    stream.write_all(&[0, 0, 0, 2, 0, 0, 0]).await.unwrap();
    stream.shutdown().await.unwrap();
    tokio::io::copy(&mut stream, &mut tokio::io::sink()).await.unwrap();
    let reports = fs::read_to_string(&server.stdout).unwrap();
    assert!(
        reports.matches(&format!("[{first_peer}] RX:")).count() >= 2,
        "{reports}"
    );
    assert!(reports.contains(&format!("[{second_peer}] RX:")), "{reports}");

    // The same server must restart the pattern after a reset and still reject corrupt data.
    let mut next = TcpStream::connect(address).await.unwrap();
    check_stream(&mut next).await;
    next.write_all(&[0, 0, 0, 0, 2]).await.unwrap();
    assert_eq!(server.wait().await.code(), Some(1));
    assert!(server.diagnostics().contains("data mismatch at offset 4"));
}

async fn direct_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let mut client = Benchmark::start(&["bench-client", "--target", &address, "--send", "4099"]);
    let (mut stream, _) = listener.accept().await.unwrap();
    check_stream(&mut stream).await;
    stream.write_all(&[0, 0, 0, 0, 1, 0, 0]).await.unwrap();
    stream.shutdown().await.unwrap();
    tokio::io::copy(&mut stream, &mut tokio::io::sink()).await.unwrap();
    assert!(client.wait().await.success(), "{}", client.diagnostics());
    assert!(fs::read_to_string(&client.stdout).unwrap().contains("Gbit/s"));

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
    assert!(fs::read_to_string(&client.stdout).unwrap().contains("RX:"));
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
