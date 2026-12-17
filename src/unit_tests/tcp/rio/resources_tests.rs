use std::{
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{ERROR_CONNECTION_ABORTED, ERROR_NETNAME_DELETED},
    Networking::WinSock::{WSA_OPERATION_ABORTED, WSAECONNABORTED, WSAECONNRESET, WSAENOTCONN, WSAESHUTDOWN},
};

use super::*;

const TIMEOUT: Duration = Duration::from_secs(20);
const DEPTH: u32 = 64;
const SOCKET_CONTEXT: usize = 0x100;
const LENGTH: u32 = 64;

fn connected_pair(port: &Arc<CompletionPort>) -> io::Result<(Socket, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let socket = registered_socket(Domain::IPV4)?;
    let request = NativeRequest::connect(port.clone(), &socket, listener.local_addr()?)?;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match port.wait(1000)? {
            Event::Native { token, result } => {
                assert_eq!(token, request.token());
                request.complete(Some(&socket), result)?;
                break;
            }
            Event::Timeout if Instant::now() < deadline => continue,
            _ => panic!("expected ConnectEx completion"),
        }
    }
    update_connect_context(&socket)?;
    loop {
        match listener.accept() {
            Ok((peer, address)) => {
                assert_eq!(address, local_addr(&socket)?);
                return Ok((socket, peer));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error),
        }
    }
}

fn close_and_drain(receives: usize, sends: usize, immediate_prefix: usize) -> io::Result<()> {
    let case = format!("{receives} reads, {sends} writes, {immediate_prefix} immediate");
    let api = Api::load()?;
    let port = Arc::new(CompletionPort::new()?);
    let (socket, peer) = connected_pair(&port)?;
    let mut cq = CompletionQueue::new(api, port.clone(), 2 * DEPTH)?;
    let total = receives + sends;
    let mut buffers = (0..total)
        .map(|_| RegisteredBuffer::new(api, LENGTH))
        .collect::<io::Result<Vec<_>>>()?;
    let rq = cq.request_queue(&socket, SOCKET_CONTEXT, DEPTH)?;
    cq.arm()?;
    for (index, buffer) in buffers.iter_mut().enumerate() {
        buffer.submit(rq, index >= receives, 0, LENGTH, index + 1, index >= immediate_prefix)?;
    }

    // Never commit the deferred suffix. Keep the silent peer alive so neither data nor peer EOF can unblock reads.
    let mut results = vec![RIORESULT::default(); total + 1];
    let mut first_notification = None;
    let mut completed = 0;
    let start = Instant::now();
    drop(socket);
    while completed < total {
        assert!(
            start.elapsed() < TIMEOUT,
            "RIO close timed out ({case}): drained {completed}/{total}, first notification {first_notification:?}"
        );
        match port.wait(1000)? {
            Event::Completion(token) => cq.notified(token)?,
            Event::Timeout => continue,
            _ => panic!("expected RIO completion notification"),
        }
        first_notification.get_or_insert_with(|| start.elapsed());
        let count = cq.dequeue(&mut results[completed..])?;
        for result in &results[completed..completed + count] {
            assert_eq!(result.SocketContext, SOCKET_CONTEXT as u64);
            let context = usize::try_from(result.RequestContext).unwrap();
            assert!((1..=total).contains(&context), "unknown request {context}");
            let buffer = &mut buffers[context - 1];
            assert!(buffer.pending, "duplicate completion for request {context}");
            buffer.complete();
        }
        completed += count;
        if completed < total {
            cq.arm()?;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(cq.dequeue(&mut results[total..])?, 0);
    cq.release();
    drop(peer);
    eprintln!(
        "RIO close ({case}): first notification {:?}, drained {elapsed:?}",
        first_notification.unwrap()
    );

    // Sends may have executed before close. Cancellation is not tied to a single provider error code.
    for result in &results[..total] {
        match result.Status {
            0 => assert!(result.BytesTransferred <= LENGTH),
            WSA_OPERATION_ABORTED | WSAECONNABORTED | WSAECONNRESET | WSAENOTCONN | WSAESHUTDOWN => {}
            status if matches!(status as u32, ERROR_CONNECTION_ABORTED | ERROR_NETNAME_DELETED) => {}
            status => panic!(
                "unexpected status {status} for request {} ({case})",
                result.RequestContext
            ),
        }
    }
    Ok(())
}

#[test]
fn close_drains_deferred_receives_without_commit() -> io::Result<()> {
    for count in [1, 8, 63] {
        close_and_drain(count, 0, count)?;
        close_and_drain(count, 0, 0)?;
    }
    Ok(())
}

#[test]
fn close_drains_deferred_sends_without_commit() -> io::Result<()> {
    for count in [1, 8, 63] {
        close_and_drain(0, count, count)?;
        close_and_drain(0, count, 0)?;
    }
    Ok(())
}

#[test]
fn close_drains_deferred_suffix_after_immediate_requests() -> io::Result<()> {
    close_and_drain(16, 0, 8)?;
    close_and_drain(0, 16, 8)
}

#[test]
fn close_drains_deferred_requests_in_both_directions_without_commit() -> io::Result<()> {
    close_and_drain(8, 8, 0)
}
