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
    for listener in [AcceptSource::Socks5, AcceptSource::Rpc] {
        let result = listener.handle_error(ErrorKind::InvalidInput.into(), &mut None);
        assert!(matches!(result, Err(Error::Service { source, .. }) if source.kind() == ErrorKind::InvalidInput));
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
async fn accept_backoff_allows_other_listener_and_shutdown() {
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (blocked, ready) in [
            (AcceptSource::Socks5, AcceptSource::Rpc),
            (AcceptSource::Rpc, AcceptSource::Socks5),
        ] {
            let mut retry_at = None;
            let before = Instant::now();
            blocked
                .handle_error(io::ErrorKind::OutOfMemory.into(), &mut retry_at)
                .unwrap();
            let delay = Duration::from_secs(15);
            assert!((before + delay..=Instant::now() + delay).contains(&retry_at.unwrap()));

            let mut other_retry_at = Some(before);
            ready
                .handle_error(io::ErrorKind::Interrupted.into(), &mut other_retry_at)
                .unwrap();
            assert!(other_retry_at.is_none());
            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            tokio::select! {
                biased;
                () = wait_for_accept_retry(retry_at) => panic!("accept backoff finished early"),
                incoming = async {
                    wait_for_accept_retry(other_retry_at).await;
                    listener.accept().await
                } => assert_eq!(incoming.unwrap().1, client.local_addr().unwrap()),
            }

            let stop = CancellationToken::new();
            stop.cancel();
            tokio::select! {
                biased;
                () = wait_for_accept_retry(retry_at) => panic!("backoff lost after another accept"),
                () = stop.cancelled() => {},
            }
        }
    })
    .await
    .unwrap();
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
