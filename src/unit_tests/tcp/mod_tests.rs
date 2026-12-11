#[cfg(windows)]
use super::RioService;
use super::{
    Connector, IoOptimizeConfig, Listener, Service, Session, SocketAddr, Stream, TokioService,
    vectored::{read_exact_vectored, write_all_vectored},
};

use std::{
    io::{self, IoSlice, IoSliceMut},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::timeout,
};

async fn service<S: Service>(optimize: bool) -> S {
    S::start(
        &IoOptimizeConfig {
            enabled: optimize,
            buffer_size: optimize.then_some(16 * 1024),
            queue_size: optimize.then_some(10_000),
        },
        2,
    )
    .await
    .unwrap()
}

#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn optimized_backend_rejects_missing_or_invalid_settings() {
    async fn check<S: Service>(buffer_size: Option<u32>, queue_size: Option<u32>, max_connections: u32) {
        let config = IoOptimizeConfig {
            enabled: true,
            buffer_size,
            queue_size,
        };
        assert!(
            matches!(S::start(&config, max_connections).await, Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }

    for buffer_size in [None, Some(0), Some(i32::MAX as u32 + 1)] {
        #[cfg(target_os = "linux")]
        check::<TokioService>(buffer_size, None, 1).await;
        #[cfg(windows)]
        check::<RioService>(buffer_size, Some(10_000), 1).await;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE;

        for queue_size in [None, Some(0), Some(RIO_MAX_CQ_SIZE + 1)] {
            check::<RioService>(Some(16 * 1024), queue_size, 1).await;
        }
        check::<RioService>(Some(16 * 1024), Some(10_000), 0).await;
        if let Ok(limit) = u32::try_from(tokio::sync::Semaphore::MAX_PERMITS + 1) {
            check::<RioService>(Some(16 * 1024), Some(10_000), limit).await;
        }
    }
}

#[tokio::test]
async fn tcp_creation_preserves_connection_and_stream_semantics() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let session = service.session();
        let connector = session.connector();
        let address = listener.local_addr().unwrap();
        let candidates = ["127.0.0.1:0".parse().unwrap(), address];
        let (client, peer) = tokio::join!(connector.connect(&candidates[..]), listener.accept());
        let mut client = client.unwrap();
        let (mut peer, source) = peer.unwrap();
        assert_eq!(source, client.local_addr().unwrap());
        assert_eq!(client.peer_addr().unwrap(), address);
        assert_eq!(peer.peer_addr().unwrap(), source);
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"request");
        peer.write_all(b"reply").await.unwrap();
        peer.shutdown().await.unwrap();
        data.clear();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"reply");
        drop((client, peer));

        let (client, peer) = tokio::join!(connector.connect(("localhost", address.port())), listener.accept());
        assert_eq!(client.unwrap().local_addr().unwrap(), peer.unwrap().1);
        drop(listener);
        service.shutdown().await.unwrap();
    }
    timeout(Duration::from_secs(20), async {
        check::<TokioService>(false).await;
        #[cfg(not(windows))]
        check::<TokioService>(true).await;
        #[cfg(windows)]
        check::<RioService>(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_rejects_empty_address_candidates() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let session = service.session();
        let error = session.connector().connect(&[] as &[SocketAddr]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        service.shutdown().await.unwrap();
    }
    timeout(Duration::from_secs(20), async {
        check::<TokioService>(false).await;
        #[cfg(not(windows))]
        check::<TokioService>(true).await;
        #[cfg(windows)]
        check::<RioService>(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_fails_when_all_candidates_are_unreachable() {
    async fn check<S: Service>(optimize: bool, candidates: &[SocketAddr]) {
        let service = service::<S>(optimize).await;
        let session = service.session();
        let error = session.connector().connect(candidates).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        service.shutdown().await.unwrap();
    }
    timeout(Duration::from_secs(20), async {
        // Keep both ports reserved without listening, so no listener can race with the connection attempts.
        let sockets = [TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap()];
        for socket in &sockets {
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        }
        let candidates = sockets.each_ref().map(|socket| socket.local_addr().unwrap());
        check::<TokioService>(false, &candidates).await;
        #[cfg(not(windows))]
        check::<TokioService>(true, &candidates).await;
        #[cfg(windows)]
        check::<RioService>(true, &candidates).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn read_and_write_preserve_data_and_eof_after_cancelled_accept() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        assert!(timeout(Duration::from_millis(10), listener.accept()).await.is_err());
        let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let mut client = client.unwrap();
        let (mut stream, _) = accepted.unwrap();
        let send = async {
            let mut remaining = b"request".as_slice();
            while !remaining.is_empty() {
                let count = stream.write(remaining).await.unwrap();
                assert!(count > 0);
                stream.flush().await.unwrap();
                remaining = &remaining[count..];
            }
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0; 3];
            loop {
                let count = stream.read(&mut buf).await.unwrap();
                if count == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..count]);
            }
            assert_eq!(received, b"response");
        };
        let peer = async {
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"request");
            client.write_all(b"response").await.unwrap();
            client.shutdown().await.unwrap();
        };
        tokio::join!(send, peer);
        drop((stream, client, listener));
        service.shutdown().await.unwrap();
    }
    timeout(Duration::from_secs(5), async {
        check::<TokioService>(false).await;
        #[cfg(not(windows))]
        check::<TokioService>(true).await;
        #[cfg(windows)]
        check::<RioService>(true).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vectored_and_scalar_io_preserve_data_and_eof_across_backends() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let mut peer = peer.unwrap();
        let (mut stream, _) = accepted.unwrap();
        let payload: Vec<u8> = (0..32 * 1024 + 3).map(|index| (index % 251) as u8).collect();
        let (first, second) = payload.split_at(10 * 1024);
        let exchange_stream = async {
            stream.write_all(b"request").await.unwrap();
            write_all_vectored(
                &mut stream,
                &mut [IoSlice::new(first), IoSlice::new(b""), IoSlice::new(second)],
            )
            .await
            .unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();

            let mut header = [0; 5];
            let mut bytes = vec![0; payload.len()];
            let (left, right) = bytes.split_at_mut(10 * 1024);
            read_exact_vectored(
                &mut stream,
                &mut [
                    IoSliceMut::new(&mut header),
                    IoSliceMut::new(left),
                    IoSliceMut::new(&mut []),
                    IoSliceMut::new(right),
                ],
            )
            .await
            .unwrap();
            assert_eq!(&header, b"reply");
            assert_eq!(bytes, payload);
            let mut tail = [0; 4];
            stream.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"tail");
            let error = read_exact_vectored(&mut stream, &mut [IoSliceMut::new(&mut tail)])
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(stream.read(&mut tail).await.unwrap(), 0);
        };
        let exchange_peer = async {
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, [b"request".as_slice(), &payload].concat());
            peer.write_all(b"reply").await.unwrap();
            peer.write_all(&payload).await.unwrap();
            peer.write_all(b"tail").await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(exchange_stream, exchange_peer);
        drop((stream, peer, listener));
        service.shutdown().await.unwrap();
    }
    timeout(Duration::from_secs(20), async {
        check::<TokioService>(false).await;
        #[cfg(not(windows))]
        check::<TokioService>(true).await;
        #[cfg(windows)]
        check::<RioService>(true).await;
    })
    .await
    .unwrap();
}
