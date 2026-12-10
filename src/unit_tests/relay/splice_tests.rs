use super::*;

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const TEST_PIPE_SIZE: usize = 16 * 1024;

#[test]
fn pipe_uses_kernel_adjusted_capacity() {
    let (reference, _write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    // Shrink to the kernel's minimum capacity without assuming a page size.
    let expected = fcntl_setpipe_size(&reference, 1).unwrap();
    let pipe = Pipe::new(1).unwrap();
    assert_eq!(pipe.capacity, expected);
    assert_eq!(fcntl_getpipe_size(&pipe.read).unwrap(), expected);
}

async fn tcp_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    (peer.unwrap(), accepted.unwrap().0)
}

#[tokio::test]
async fn splice_preserves_large_transfers_and_half_close() {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, downstream) = tcp_pair(&listener).await;
        let (mut target, upstream) = tcp_pair(&listener).await;
        let request: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..256 * 1024).map(|i| (i % 239) as u8).collect();
        let mut stats = TransferStats::default();
        let exchange_client = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let exchange_target = async {
            let mut received = Vec::new();
            target.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
            target.write_all(&response).await.unwrap();
            target.shutdown().await.unwrap();
        };
        let (result, (), ()) = tokio::join!(
            transfer(&downstream, &upstream, &mut stats, TEST_PIPE_SIZE),
            exchange_client,
            exchange_target
        );
        result.unwrap();
        assert_eq!(stats.client_to_target, request.len() as u64);
        assert_eq!(stats.target_to_client, response.len() as u64);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn splice_transfers_both_directions_under_backpressure() {
    timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, downstream) = tcp_pair(&listener).await;
        let (mut target, upstream) = tcp_pair(&listener).await;
        for stream in [&downstream, &upstream] {
            rustix::net::sockopt::set_socket_send_buffer_size(stream, 16 * 1024).unwrap();
        }
        let request: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..768 * 1024).map(|i| (i % 239) as u8).collect();
        let (mut client_read, mut client_write) = client.split();
        let (mut target_read, mut target_write) = target.split();
        let mut stats = TransferStats::default();
        let send_client = async {
            client_write.write_all(&request).await.unwrap();
            client_write.shutdown().await.unwrap();
        };
        let send_target = async {
            target_write.write_all(&response).await.unwrap();
            target_write.shutdown().await.unwrap();
        };
        let recv_client = async {
            let mut received = Vec::new();
            client_read.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        let recv_target = async {
            let mut received = Vec::new();
            target_read.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, request);
        };
        let (result, (), (), (), ()) = tokio::join!(
            transfer(&downstream, &upstream, &mut stats, TEST_PIPE_SIZE),
            send_client,
            send_target,
            recv_client,
            recv_target,
        );
        result.unwrap();
        assert_eq!(stats.client_to_target, request.len() as u64);
        assert_eq!(stats.target_to_client, response.len() as u64);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn splice_cancellation_preserves_partial_counts() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, downstream) = tcp_pair(&listener).await;
        let (mut target, upstream) = tcp_pair(&listener).await;
        let mut stats = TransferStats::default();
        let exchange = async {
            client.write_all(b"partial").await.unwrap();
            let mut bytes = [0; 7];
            target.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"partial");
            target.write_all(b"reply").await.unwrap();
            let mut bytes = [0; 5];
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"reply");
        };
        tokio::select! {
            result = transfer(&downstream, &upstream, &mut stats, TEST_PIPE_SIZE) => panic!("relay ended unexpectedly: {result:?}"),
            () = exchange => {},
        }
        assert_eq!(stats.client_to_target, 7);
        assert_eq!(stats.target_to_client, 5);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn splice_write_failure_preserves_counts_and_ends_both_directions() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, downstream) = tcp_pair(&listener).await;
        let (mut target, upstream) = tcp_pair(&listener).await;
        let mut stats = TransferStats::default();
        let exchange = async {
            client.write_all(b"delivered").await.unwrap();
            let mut bytes = [0; 9];
            target.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"delivered");
            // Force the next pipe-to-socket operation to fail while the reverse
            // direction is still open and idle.
            shutdown(&upstream, Shutdown::Write).unwrap();
            client.write_all(b"not delivered").await.unwrap();
        };
        let (result, ()) = tokio::join!(transfer(&downstream, &upstream, &mut stats, TEST_PIPE_SIZE), exchange);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(stats.client_to_target, 9);
        assert_eq!(stats.target_to_client, 0);
    })
    .await
    .unwrap();
}
