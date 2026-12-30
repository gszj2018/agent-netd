use std::{
    fs::{self, File},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use yaml_serde::Value as YamlValue;

use super::config::{sample_config, sample_policy, yaml_text};

// A probe connection would consume a session slot and generate additional audit records.
pub(crate) const SOCKS5_READY: &str = "SOCKS5 listener ready";

// The production CLI requires a nonzero listen port. Obtain a candidate from the OS,
// then release it immediately before starting our child. A bind race must fail the test.
pub(crate) struct Server {
    child: Child,
    pub(crate) stderr: PathBuf,
    pub(crate) stdout: PathBuf,
    address: SocketAddr,
}

impl Server {
    pub(crate) async fn start(root: &Path, customize: impl FnOnce(&mut YamlValue, &mut YamlValue)) -> Self {
        Self::start_with_args(root, customize, &[]).await
    }

    pub(crate) async fn start_with_args(
        root: &Path,
        customize: impl FnOnce(&mut YamlValue, &mut YamlValue),
        extra_args: &[&str],
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agent-netd"));
        command.stdin(Stdio::null());
        Self::start_with_command(root, customize, extra_args, command).await
    }

    pub(crate) async fn start_with_command(
        root: &Path,
        customize: impl FnOnce(&mut YamlValue, &mut YamlValue),
        extra_args: &[&str],
        mut command: Command,
    ) -> Self {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let config = root.join("config.yaml");
        let policy = root.join("policy.yaml");
        let stdout = root.join("stdout.jsonl");
        let stderr = root.join("stderr.txt");
        let mut main = sample_config(&policy);
        main["server"]["listen"] = address.to_string().into();
        main["limits"]["max_connections"] = 2.into();
        let mut policy_config = sample_policy();
        policy_config["acl"]["rules"] = yaml_serde::from_str("[{ cidr: 127.0.0.1, action: allow }]").unwrap();
        customize(&mut main, &mut policy_config);
        fs::write(&config, yaml_text(&main)).unwrap();
        fs::write(&policy, yaml_text(&policy_config)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        }
        command
            .current_dir(root)
            .args(["serve", "--config", "config.yaml"])
            .args(extra_args)
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_FDS_FIRST_FD")
            .env_remove("LISTEN_FDNAMES")
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap());
        drop(reservation);
        let mut server = Self {
            child: command.spawn().unwrap(),
            stderr,
            stdout,
            address,
        };
        let rpc_enabled = extra_args
            .iter()
            .any(|arg| matches!(*arg, "--rpc-tcp" | "--rpc-unix" | "--rpc-named-pipe" | "--rpc-systemd"));
        timeout(Duration::from_secs(10), async {
            loop {
                let text = fs::read_to_string(&server.stderr).unwrap_or_default();
                assert!(
                    server.child.try_wait().unwrap().is_none(),
                    "server exited before readiness: {text}"
                );
                if text.contains(SOCKS5_READY) && (!rpc_enabled || text.contains("RPC listener ready")) {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server readiness deadline");
        server
    }

    pub(crate) async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.address).await.unwrap()
    }

    pub(crate) fn assert_tls_backend(&self, optimize: bool) {
        // A successful HTTPS exchange alone cannot distinguish the two downstream transports.
        let backend = if cfg!(windows) && optimize { "RIO" } else { "Tokio" };
        let diagnostics = fs::read_to_string(&self.stderr).unwrap();
        assert!(diagnostics.contains(&format!("TLS established over {backend}")));
    }

    pub(crate) fn records(&self) -> Vec<Value> {
        let text = fs::read_to_string(&self.stdout).unwrap();
        // An in-progress last record may not yet have its newline.
        text.split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    pub(crate) async fn wait_for_end(&self, client: SocketAddr, result: &str) -> Value {
        let client = client.to_string();
        timeout(Duration::from_secs(6), async {
            loop {
                if let Some(record) = self
                    .records()
                    .into_iter()
                    .find(|record| record["event"] == "end" && record["client"] == client && record["result"] == result)
                {
                    return record;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("missing end event {result} for {client}: {:?}", self.records()))
    }

    /// Wait for a new generation using the service's JSON diagnostics.
    #[cfg(unix)]
    pub(crate) async fn hangup(&mut self, generation: u64) {
        assert!(self.child.try_wait().unwrap().is_none());
        use rustix::process::{Pid, Signal, kill_process};
        // As in stop_on_unix, PID reuse is prevented only while no other code or SIGCHLD policy reaps the child.
        kill_process(Pid::from_raw(self.child.id().try_into().unwrap()).unwrap(), Signal::HUP).unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let text = fs::read_to_string(&self.stderr).unwrap();
                assert!(self.child.try_wait().unwrap().is_none(), "service exited: {text}");
                if text.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                        let fields = &entry["fields"];
                        fields["source"] == "sighup" && fields["generation"] == generation
                    })
                }) {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SIGHUP reload deadline");
    }

    pub(crate) async fn stop_on_unix(&mut self) {
        super::e2e::stop_on_unix(&mut self.child, &self.stderr).await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
