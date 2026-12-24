use std::{
    io::{Read, Seek, SeekFrom},
    path::Path,
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) async fn wait_for_exit(child: &mut Child) -> ExitStatus {
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(unix)]
pub(super) async fn stop_on_unix(child: &mut Child, stderr: &Path) {
    use rustix::process::{Pid, Signal, kill_process};

    let diagnostics = || std::fs::read_to_string(stderr).unwrap();
    assert!(
        child.try_wait().unwrap().is_none(),
        "child exited early: {}",
        diagnostics()
    );
    // Signal only the child, never the process group. Even if it exits after try_wait, its PID stays reserved
    // until reaped. This requires the fixture to be the sole reaper and SIGCHLD auto-reaping to be disabled.
    let pid = Pid::from_raw(child.id().try_into().unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    let status = tokio::time::timeout(Duration::from_secs(5), wait_for_exit(child))
        .await
        .expect("child shutdown deadline");
    assert!(status.success(), "child exit failed ({status}): {}", diagnostics());
}

// Other platforms retain the fixture's existing Drop cleanup.
#[cfg(not(unix))]
pub(super) async fn stop_on_unix(_child: &mut Child, _stderr: &Path) {}

pub(crate) fn run_cli(cwd: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agent-netd"));
    command
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDS_FIRST_FD")
        .env_remove("LISTEN_FDNAMES");
    run_command(command)
}

pub(crate) fn run_command(mut command: Command) -> Output {
    let mut stdout = tempfile::tempfile().expect("create stdout capture");
    let mut stderr = tempfile::tempfile().expect("create stderr capture");
    let mut child = command
        .stdout(stdout.try_clone().expect("duplicate stdout capture"))
        .stderr(stderr.try_clone().expect("duplicate stderr capture"))
        .spawn()
        .expect("start agent-netd");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("CLI did not complete successfully within the wait deadline: {result:?}");
            }
        }
    };
    stdout.seek(SeekFrom::Start(0)).unwrap();
    stderr.seek(SeekFrom::Start(0)).unwrap();
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    stdout.read_to_end(&mut output.stdout).unwrap();
    stderr.read_to_end(&mut output.stderr).unwrap();
    output
}
