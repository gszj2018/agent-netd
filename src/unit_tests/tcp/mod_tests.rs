#[cfg(windows)]
use super::RioService;
use super::{Connector, IoOptimizeConfig, Listener, Service, Session, SocketAddr, Stream, TokioService, io};

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::timeout,
};

async fn service<S: Service>(optimize: bool) -> S {
    S::start(
        &IoOptimizeConfig {
            enabled: optimize,
            buffer_size: 16 * 1024,
        },
        2,
    )
    .await
    .unwrap()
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
async fn recv_and_send_preserve_data_and_eof_after_cancelled_accept() {
    async fn check<S: Service>(optimize: bool) {
        let service = service::<S>(optimize).await;
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        assert!(timeout(Duration::from_millis(10), listener.accept()).await.is_err());
        let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let mut client = client.unwrap();
        let (mut stream, _) = accepted.unwrap();
        assert_eq!(stream.recv(&mut []).await.unwrap(), 0);
        let send = async {
            let mut remaining = b"request".as_slice();
            while !remaining.is_empty() {
                let count = stream.send(remaining).await.unwrap();
                assert!(count > 0);
                remaining = &remaining[count..];
            }
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0; 3];
            loop {
                let count = stream.recv(&mut buf).await.unwrap();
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
