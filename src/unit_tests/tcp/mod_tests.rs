use crate::unit_test_kit::support::expect_protocol_bytes;

#[cfg(windows)]
use super::RioService;
use super::{
    Connector, IoOptimizeConfig, Listener, ProtocolRead, ProtocolWrite, Service, Session, SocketAddr, Stream,
    TokioService,
};

use std::{
    io::{self, IoSlice},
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
        client.send_segments(&mut [IoSlice::new(b"request")]).await.unwrap();
        client.flush_protocol().await.unwrap();
        expect_protocol_bytes(&mut peer, b"request").await;
        peer.send_segments(&mut [IoSlice::new(b"reply")]).await.unwrap();
        peer.flush_protocol().await.unwrap();
        expect_protocol_bytes(&mut client, b"reply").await;
        drop(peer);
        client.receive(1, |bytes| assert!(bytes.is_empty())).await.unwrap();
        drop(client);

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
            stream.send_segments(&mut [IoSlice::new(b"request")]).await.unwrap();
            stream.flush_protocol().await.unwrap();
            let mut received = Vec::new();
            while stream
                .receive(3, |bytes| {
                    received.extend_from_slice(bytes);
                    !bytes.is_empty()
                })
                .await
                .unwrap()
            {}
            assert_eq!(received, b"response");
        };
        let peer = async {
            let mut data = [0; b"request".len()];
            client.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"request");
            client.write_all(b"response").await.unwrap();
            client.shutdown().await.unwrap();
        };
        tokio::join!(send, peer);
        drop(stream);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        drop((client, listener));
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
async fn segmented_protocol_io_preserves_data_and_eof_across_backends() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let mut peer = peer.unwrap();
        let (mut stream, _) = accepted.unwrap();
        let payload: Vec<u8> = (0..32 * 1024 + 3).map(|index| (index % 251) as u8).collect();
        let (first, second) = payload.split_at(10 * 1024);
        let exchange_stream = async {
            stream.send_segments(&mut [IoSlice::new(b"request")]).await.unwrap();
            stream
                .send_segments(&mut [IoSlice::new(first), IoSlice::new(b""), IoSlice::new(second)])
                .await
                .unwrap();
            stream.flush_protocol().await.unwrap();

            stream
                .receive_exact(5, |bytes| assert_eq!(bytes, b"reply"))
                .await
                .unwrap();
            expect_protocol_bytes(&mut stream, &payload).await;
            expect_protocol_bytes(&mut stream, b"tail").await;
            let error = stream.receive_byte().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            stream.receive(4, |bytes| assert!(bytes.is_empty())).await.unwrap();
        };
        let exchange_peer = async {
            let expected = [b"request".as_slice(), &payload].concat();
            let mut received = vec![0; expected.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            peer.write_all(b"reply").await.unwrap();
            peer.write_all(&payload).await.unwrap();
            peer.write_all(b"tail").await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(exchange_stream, exchange_peer);
        drop(stream);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        drop((peer, listener));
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
