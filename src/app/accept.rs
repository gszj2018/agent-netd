//! Listener accept error classification and retry backoff.

use std::{io, time::Duration};

use tokio::time::{Instant, sleep_until};

#[cfg(test)]
#[path = "../unit_tests/app/accept_tests.rs"]
mod tests;

pub(super) const ACCEPT_BACKOFF: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AcceptErrorAction {
    Retry,
    Backoff,
    Fatal,
}

pub(super) fn classify_accept_error(error: &io::Error) -> AcceptErrorAction {
    match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => AcceptErrorAction::Retry,
        io::ErrorKind::OutOfMemory
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::TimedOut => AcceptErrorAction::Backoff,
        _ if is_transient_accept_error(error) => AcceptErrorAction::Backoff,
        _ => AcceptErrorAction::Fatal,
    }
}

#[cfg(unix)]
fn is_transient_accept_error(error: &io::Error) -> bool {
    use rustix::io::Errno;

    let errno = Errno::from_io_error(error);
    #[cfg(target_os = "linux")]
    if errno == Some(Errno::NONET) {
        return true;
    }
    matches!(
        errno,
        Some(
            Errno::MFILE
                | Errno::NFILE
                | Errno::NOBUFS
                | Errno::NOMEM
                | Errno::HOSTDOWN
                | Errno::PROTO
                | Errno::NOPROTOOPT
        )
    )
}

#[cfg(windows)]
fn is_transient_accept_error(error: &io::Error) -> bool {
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_SYSTEM_RESOURCES, ERROR_OUTOFMEMORY, ERROR_TOO_MANY_OPEN_FILES},
        Networking::WinSock::{WSA_NOT_ENOUGH_MEMORY, WSAEHOSTDOWN, WSAEMFILE, WSAENETRESET, WSAENOBUFS},
    };

    error.raw_os_error().is_some_and(|code| {
        matches!(
            code,
            WSAEMFILE | WSAENOBUFS | WSA_NOT_ENOUGH_MEMORY | WSAEHOSTDOWN | WSAENETRESET
        ) || matches!(
            code as u32,
            ERROR_TOO_MANY_OPEN_FILES | ERROR_OUTOFMEMORY | ERROR_NO_SYSTEM_RESOURCES
        )
    })
}

pub(super) async fn wait_for_accept_retry(retry_at: Option<Instant>) {
    if let Some(retry_at) = retry_at {
        sleep_until(retry_at).await;
    }
}
