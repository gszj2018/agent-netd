#![cfg(target_os = "linux")]

use std::{
    fs,
    net::{TcpListener, UdpSocket},
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, net::UnixListener},
    },
    path::Path,
    process::{Command, Stdio},
};
use support::{
    config::{sample_config, sample_policy, yaml_text},
    e2e::{run_cli, run_command},
    socks5::Server,
};

mod support;

// A launch adapter only: provide activation metadata in the child and move
// the test-owned descriptor from FD 0 to the chosen activation FD.
// No real systemd units, inherited service descriptors or host configuration.
fn launcher(fd: OwnedFd, script: &str) -> Command {
    let mut command = Command::new("sh");
    command
        .args(["-c", script, "activation-fixture", env!("CARGO_BIN_EXE_agent-netd")])
        .stdin(Stdio::from(fd))
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDS_FIRST_FD")
        .env_remove("LISTEN_FDNAMES");
    command
}

const ONE: &str = "exec 3<&0; export LISTEN_PID=$$ LISTEN_FDS=1; exec \"$@\" </dev/null";
const ALTERNATIVE: &str =
    "exec 4<&0; unset LISTEN_PID; export LISTEN_FDS=1 LISTEN_FDS_FIRST_FD=4; exec \"$@\" </dev/null";
const TWO: &str = "exec 3<&0 4<&0; export LISTEN_PID=$$ LISTEN_FDS=2; exec \"$@\" </dev/null";
const MISSING: &str = "exec 3<&-; export LISTEN_PID=$$ LISTEN_FDS=1; exec \"$@\" </dev/null";

fn assert_rejected(root: &Path, address: std::net::SocketAddr, mut command: Command, args: &[&str], message: &str) {
    command
        .current_dir(root)
        .args(["serve", "--config", "config.yaml"])
        .args(args);
    let result = run_command(command);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "unexpected activation success: {stderr}");
    assert!(stderr.contains(message), "unexpected activation error: {stderr}");
    assert!(!stderr.contains("SOCKS5 listener ready"));
    assert!(TcpListener::bind(address).is_ok());
}

#[tokio::test]
async fn systemd_activation_and_mode_consistency() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_address = listener.local_addr().unwrap();
    let command = launcher(listener.try_clone().unwrap().into(), ONE);
    let mut server = Server::start_with_command(&root, |_, _| {}, &["--rpc-systemd"], command).await;
    drop(listener);
    let result = run_cli(&root, &["reload", "--rpc-tcp", &rpc_address.to_string()]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stdout).contains("generation 2"));
    server.stop().await;
    // The activated TCP descriptor has no remaining owner in the service.
    // A fresh bind can be affected by TCP TIME_WAIT, so use the actual RPC call.
    assert!(
        !run_cli(&root, &["reload", "--rpc-tcp", &rpc_address.to_string()])
            .status
            .success()
    );
    drop(server);

    let path = root.join("activated.sock");
    // This isolated test target has a single test. Bind using a relative path,
    // then restore the original CWD before launching the service.
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&root).unwrap();
    let listener = UnixListener::bind("activated.sock");
    std::env::set_current_dir(cwd).unwrap();
    let listener = listener.unwrap();
    assert_eq!(
        listener.local_addr().unwrap().as_pathname(),
        Some(Path::new("activated.sock"))
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut server = Server::start_with_command(
        &root,
        |_, _| {},
        &["--rpc-systemd"],
        launcher(listener.into(), ALTERNATIVE),
    )
    .await;
    let result = run_cli(&root, &["reload", "--rpc-unix", path.to_str().unwrap()]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    server.stop().await;
    assert!(path.exists(), "systemd owns the activation path");
    fs::remove_file(path).unwrap();
    drop(server);

    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socks.local_addr().unwrap();
    let mut config = sample_config(&root.join("policy.yaml"));
    config["server"]["listen"] = address.to_string().into();
    fs::write(root.join("config.yaml"), yaml_text(&config)).unwrap();
    fs::write(root.join("policy.yaml"), yaml_text(&sample_policy())).unwrap();
    drop(socks);
    let activation = TcpListener::bind("127.0.0.1:0").unwrap();
    let explicit_addr = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc = explicit_addr.local_addr().unwrap();
    drop(explicit_addr);
    for args in [vec![], vec!["--rpc-tcp", &rpc.to_string()]] {
        assert_rejected(
            &root,
            address,
            launcher(activation.try_clone().unwrap().into(), ONE),
            &args,
            "requires --rpc-systemd",
        );
        assert!(TcpListener::bind(rpc).is_ok());
    }
    let mode = ["--rpc-systemd"];
    let result = run_cli(&root, &["serve", "--config", "config.yaml", "--rpc-systemd"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires exactly one"));
    assert!(TcpListener::bind(address).is_ok());
    assert_rejected(
        &root,
        address,
        launcher(activation.try_clone().unwrap().into(), TWO),
        &mode,
        "requires exactly one",
    );
    assert_rejected(
        &root,
        address,
        launcher(activation.into(), MISSING),
        &mode,
        "invalid systemd activation socket",
    );
    assert_rejected(
        &root,
        address,
        launcher(UdpSocket::bind("127.0.0.1:0").unwrap().into(), ONE),
        &mode,
        "invalid systemd activation socket",
    );
    let file = fs::File::open(root.join("config.yaml")).unwrap();
    assert_rejected(
        &root,
        address,
        launcher(file.into(), ONE),
        &mode,
        "invalid systemd activation socket",
    );
    let socket = rustix::net::socket(rustix::net::AddressFamily::INET, rustix::net::SocketType::STREAM, None).unwrap();
    assert_rejected(&root, address, launcher(socket, ONE), &mode, "listening stream socket");
}
