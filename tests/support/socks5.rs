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
                if text.contains("SOCKS5 listener ready") && (!rpc_enabled || text.contains("RPC listener ready")) {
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

    #[cfg(unix)]
    pub(crate) async fn hangup(&mut self, generation: u64) {
        assert!(self.child.try_wait().unwrap().is_none());
        use rustix::process::{Pid, Signal, kill_process};
        kill_process(Pid::from_raw(self.child.id().try_into().unwrap()).unwrap(), Signal::HUP).unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let text = fs::read_to_string(&self.stderr).unwrap();
                assert!(self.child.try_wait().unwrap().is_none(), "service exited: {text}");
                if text.lines().any(|line| {
                    line.contains("Configuration reload committed")
                        && line.contains("source=\"sighup\"")
                        && line.contains(&format!("generation={generation}"))
                }) {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SIGHUP reload deadline");
    }

    #[cfg(unix)]
    pub(crate) async fn stop(&mut self) {
        assert!(self.child.try_wait().unwrap().is_none());
        // Send SIGTERM only to the still-owned child. No process discovery or group signal.
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "service exit failed: {}",
                        fs::read_to_string(&self.stderr).unwrap()
                    );
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("shutdown deadline");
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
