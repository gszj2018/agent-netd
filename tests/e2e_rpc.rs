use std::{fs, io, net::SocketAddr, path::Path, time::Duration};

use serde_json::{Value, json};
use support::{config::yaml_text, e2e::run_cli, socks5::Server};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

mod support;

async fn response(stream: &mut BufReader<TcpStream>) -> Value {
    let mut line = String::new();
    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    serde_json::from_str(&line).unwrap()
}

fn deny_policy(root: &Path) {
    let path = root.join("policy.yaml");
    let mut policy: yaml_serde::Value = yaml_serde::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    policy["acl"]["rules"] = yaml_serde::from_str("[]").unwrap();
    fs::write(path, yaml_text(&policy)).unwrap();
}

async fn connect(server: &Server, target: SocketAddr, expected: u8) -> TcpStream {
    let mut client = server.connect().await;
    let mut request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(target.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    assert_eq!(client.read_u16().await.unwrap(), 0x0500);
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], expected);
    client
}

#[tokio::test]
async fn rpc_endpoints_and_reload() {
    timeout(Duration::from_secs(40), async {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let address_arg = address.to_string();
        let mut server = Server::start_with_args(&root, |_, _| drop(reservation), &["--rpc-tcp", &address_arg]).await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut old = connect(&server, target.local_addr().unwrap(), 0).await;
        let (mut peer, _) = target.accept().await.unwrap();
        let mut rpc = BufReader::new(TcpStream::connect(address).await.unwrap());
        rpc.get_mut()
            .write_all(b"{\"id\":7,\"method\":\"unknown\"}\r\n{\"id\":7,\"method\":\"reload\",\"path\":\"bad\"}\n")
            .await
            .unwrap();
        assert_eq!(response(&mut rpc).await["error"]["code"], "method_not_found");
        let invalid = response(&mut rpc).await;
        assert_eq!(invalid["id"], 7);
        assert_eq!(invalid["error"]["code"], "invalid_request");
        for (message, expect_response) in [
            (b"{\"id\":null,\"method\":\"reload\"}\n".to_vec(), true),
            (vec![b'x'; 8193], false),
            (b"\xff\n".to_vec(), false),
        ] {
            let mut broken = BufReader::new(TcpStream::connect(address).await.unwrap());
            broken.get_mut().write_all(&message).await.unwrap();
            if expect_response {
                let error = response(&mut broken).await;
                assert!(error["id"].is_null());
                assert_eq!(error["error"]["code"], "invalid_request");
            }
            // An overlong frame can leave unread bytes and close with a reset.
            match broken.read_u8().await {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) => {}
                other => panic!("expected RPC connection closure: {other:?}"),
            }
        }
        let mut truncated = BufReader::new(TcpStream::connect(address).await.unwrap());
        truncated
            .get_mut()
            .write_all(b"{\"id\":1,\"method\":\"reload\"")
            .await
            .unwrap();
        truncated.get_mut().shutdown().await.unwrap();
        assert_eq!(response(&mut truncated).await["error"]["code"], "invalid_request");
        // Change both the policy and the ignored static main configuration.
        fs::write(root.join("config.yaml"), "invalid main configuration").unwrap();
        deny_policy(&root);
        rpc.get_mut()
            .write_all(b"{\"id\":18446744073709551615,\"method\":")
            .await
            .unwrap();
        rpc.get_mut()
            .write_all(b"\"reload\"}\n{\"id\":18446744073709551615,\"method\":\"reload\"}")
            .await
            .unwrap();
        // EOF terminates the complete second request without a trailing LF.
        rpc.get_mut().shutdown().await.unwrap();
        assert_eq!(
            response(&mut rpc).await,
            json!({"id":u64::MAX,"result":{"generation":2}})
        );
        assert_eq!(
            response(&mut rpc).await,
            json!({"id":u64::MAX,"result":{"generation":3}})
        );
        let denied = connect(&server, target.local_addr().unwrap(), 2).await;
        let end = server.wait_for_end(denied.local_addr().unwrap(), "denied").await;
        assert_eq!(end["generation"], 3);
        old.write_all(b"old").await.unwrap();
        let mut bytes = [0; 3];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"old");
        peer.write_all(b"yes").await.unwrap();
        old.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"yes");
        fs::write(root.join("policy.yaml"), "invalid policy").unwrap();
        let output = run_cli(&root, &["reload", "--rpc-tcp", &address_arg]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Configuration reload failed"));
        let denied = connect(&server, target.local_addr().unwrap(), 2).await;
        assert_eq!(
            server.wait_for_end(denied.local_addr().unwrap(), "denied").await["generation"],
            3
        );
        server.stop_on_unix().await;
        drop(server);
        assert!(!run_cli(&root, &["reload", "--rpc-tcp", &address_arg]).status.success());
        verify_local_endpoint().await;
        #[cfg(unix)]
        {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let mut server = Server::start(&root, |main, _| {
                main["logging"]["error"]["format"] = "json".into();
            })
            .await;
            deny_policy(&root);
            server.hangup(2).await;
            let denied = connect(&server, target.local_addr().unwrap(), 2).await;
            assert_eq!(
                server.wait_for_end(denied.local_addr().unwrap(), "denied").await["generation"],
                2
            );
            server.stop_on_unix().await;
        }
    })
    .await
    .expect("RPC E2E deadline");
}

#[tokio::test]
async fn reload_reports_unknown_results_and_sanitizes_rpc_errors_without_retrying() {
    const UNKNOWN: &str = "reload result unknown";
    // A valid success padded to one byte beyond the frame limit must not be accepted.
    let mut oversized = br#"{"id":1,"result":{"generation":5}}"#.to_vec();
    oversized.resize(8193, b' ');
    oversized.push(b'\n');
    let cases: &[(&[u8], &str)] = &[
        (b"", UNKNOWN),
        (br#"{"id":1,"result":{"generation":5"#, UNKNOWN),
        (b"{\"id\":2,\"result\":{\"generation\":5}}\n", UNKNOWN),
        (b"not-json-private-detail\n", UNKNOWN),
        (
            b"{\"id\":1,\"error\":{\"code\":\"busy\",\"message\":\"private-detail\xff\"}}\n",
            UNKNOWN,
        ),
        (&oversized, UNKNOWN),
        (
            b"{\"id\":1,\"error\":{\"code\":\"busy\",\"message\":\"private-detail\"}}",
            "Configuration reload is already in progress",
        ),
        (
            b"{\"id\":1,\"error\":{\"code\":\"shutting_down\",\"message\":\"private-detail\"}}\n",
            "Service is shutting down",
        ),
    ];
    for &(reply, expected) in cases {
        timeout(Duration::from_secs(12), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let temp = tempfile::tempdir().unwrap();
            let cli = tokio::task::spawn_blocking(move || run_cli(temp.path(), &["reload", "--rpc-tcp", &address]));
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            assert_eq!(response(&mut stream).await, json!({"id":1,"method":"reload"}));
            stream.get_mut().write_all(reply).await.unwrap();
            if !reply.ends_with(b"\n") {
                stream.get_mut().shutdown().await.unwrap();
            }
            let output = cli.await.unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let message = String::from_utf8(output.stderr).unwrap();
            assert!(message.contains(expected), "{message}");
            assert!(!message.contains("private-detail") && !message.contains("generation"));
            if expected != UNKNOWN {
                assert!(!message.contains(UNKNOWN));
            }
            // Once the child exits, check both the original connection and the listener backlog for retries.
            match stream.read_u8().await {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error)
                    if reply.len() > 8192
                        && matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) => {}
                other => panic!("unexpected data after reload: {other:?}"),
            }
            assert_eq!(
                listener.into_std().unwrap().accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        })
        .await
        .expect("reload client deadline");
    }
}

async fn verify_local_endpoint() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    #[cfg(unix)]
    let (flag, name) = ("--rpc-unix", root.join("rpc.sock").to_str().unwrap().to_owned());
    #[cfg(windows)]
    let (flag, name) = (
        "--rpc-named-pipe",
        format!(
            r"\\.\pipe\agent-netd-{}-{}",
            std::process::id(),
            root.file_name().unwrap().to_string_lossy()
        ),
    );
    let mut server = Server::start_with_args(&root, |_, _| {}, &[flag, &name]).await;
    let result = run_cli(&root, &["reload", flag, &name]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stdout).contains("generation 2"));
    #[cfg(windows)]
    assert!(
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .is_err()
    );
    server.stop_on_unix().await;
    #[cfg(unix)]
    assert!(!Path::new(&name).exists());
    drop(server);
}
