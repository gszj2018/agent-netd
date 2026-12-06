use super::*;

use tokio::time::timeout;

#[test]
fn classifies_accept_error_kinds() {
    use io::ErrorKind;

    for kind in [ErrorKind::Interrupted, ErrorKind::ConnectionAborted] {
        assert_eq!(classify_accept_error(&kind.into()), AcceptErrorAction::Retry);
    }
    for kind in [
        ErrorKind::OutOfMemory,
        ErrorKind::ConnectionReset,
        ErrorKind::NetworkDown,
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
        ErrorKind::TimedOut,
    ] {
        assert_eq!(classify_accept_error(&kind.into()), AcceptErrorAction::Backoff);
    }
    for kind in [ErrorKind::InvalidInput, ErrorKind::Unsupported, ErrorKind::Other] {
        assert_eq!(classify_accept_error(&kind.into()), AcceptErrorAction::Fatal);
    }
}

#[cfg(unix)]
#[test]
fn classifies_unix_accept_errors() {
    use rustix::io::Errno;

    for errno in [
        Errno::MFILE,
        Errno::NFILE,
        Errno::NOBUFS,
        Errno::NOMEM,
        Errno::HOSTDOWN,
        Errno::PROTO,
        Errno::NOPROTOOPT,
    ] {
        let error = io::Error::from_raw_os_error(errno.raw_os_error());
        assert_eq!(classify_accept_error(&error), AcceptErrorAction::Backoff);
    }
    #[cfg(target_os = "linux")]
    assert_eq!(
        classify_accept_error(&io::Error::from_raw_os_error(Errno::NONET.raw_os_error())),
        AcceptErrorAction::Backoff
    );
    for errno in [Errno::BADF, Errno::NOTSOCK, Errno::INVAL] {
        let error = io::Error::from_raw_os_error(errno.raw_os_error());
        assert_eq!(classify_accept_error(&error), AcceptErrorAction::Fatal);
    }
}

#[cfg(windows)]
#[test]
fn classifies_windows_accept_errors() {
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_SYSTEM_RESOURCES, ERROR_OUTOFMEMORY, ERROR_TOO_MANY_OPEN_FILES},
        Networking::WinSock::{
            WSA_NOT_ENOUGH_MEMORY, WSAEHOSTDOWN, WSAEINVAL, WSAEMFILE, WSAENETRESET, WSAENOBUFS, WSAENOTSOCK,
        },
    };

    for code in [
        WSAEMFILE,
        WSAENOBUFS,
        WSA_NOT_ENOUGH_MEMORY,
        WSAEHOSTDOWN,
        WSAENETRESET,
        ERROR_TOO_MANY_OPEN_FILES as i32,
        ERROR_OUTOFMEMORY as i32,
        ERROR_NO_SYSTEM_RESOURCES as i32,
    ] {
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(code)),
            AcceptErrorAction::Backoff
        );
    }
    for code in [WSAEINVAL, WSAENOTSOCK] {
        assert_eq!(
            classify_accept_error(&io::Error::from_raw_os_error(code)),
            AcceptErrorAction::Fatal
        );
    }
}

#[tokio::test]
async fn accept_backoff_wait_is_interruptible() {
    let retry_at = Instant::now() + ACCEPT_BACKOFF;
    tokio::select! {
        biased;
        () = wait_for_accept_retry(Some(retry_at)) => panic!("accept backoff finished early"),
        () = std::future::ready(()) => {},
    }
}

#[tokio::test]
async fn accept_backoff_resumes_at_original_deadline() {
    timeout(Duration::from_secs(2), async {
        let retry_at = Instant::now() + Duration::from_millis(50);
        // Simulate another event winning select while the backoff is active.
        tokio::select! {
            biased;
            () = wait_for_accept_retry(Some(retry_at)) => {},
            () = std::future::ready(()) => {},
        }
        wait_for_accept_retry(Some(retry_at)).await;
        assert!(Instant::now() >= retry_at);
        // Polling again after the deadline must not create another backoff.
        wait_for_accept_retry(Some(retry_at)).await;
        wait_for_accept_retry(None).await;
    })
    .await
    .unwrap();
}
