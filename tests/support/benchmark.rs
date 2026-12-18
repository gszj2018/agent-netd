//! Production benchmark command with isolated output and child cleanup.

use std::{
    fs::{self, File},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};

use tempfile::TempDir;
use tokio::time::sleep;

pub(crate) struct Benchmark {
    pub(crate) child: Child,
    pub(crate) stdout: PathBuf,
    stderr: PathBuf,
    pub(crate) root: TempDir,
}

impl Benchmark {
    pub(crate) fn start(args: &[&str]) -> Self {
        Self::start_in(tempfile::tempdir().unwrap(), args)
    }

    pub(crate) fn start_in(root: TempDir, args: &[&str]) -> Self {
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
            root,
        }
    }

    pub(crate) fn diagnostics(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap()
    }

    pub(crate) async fn wait(&mut self) -> ExitStatus {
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
