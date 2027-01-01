use crate::unit_test_kit::support::{expect_protocol_bytes, io_config};

#[cfg(windows)]
use super::RioService;
use super::{
    Connector, IoOptimizeConfig, Listener, ProtocolEncoder, ProtocolRead, ProtocolWrite, Service, SocketAddr, Stream,
    TokioConnector, TokioService,
};

use std::{io, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn service<S: Service>(optimize: bool) -> S {
    S::start(&io_config(optimize, 1024), 2).await.unwrap()
}

#[tokio::test]
async fn tcp_backends_reject_invalid_settings() {
    async fn check<S: Service>(config: IoOptimizeConfig, max_connections: u32) {
        assert!(
            matches!(S::start(&config, max_connections).await, Err(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }

    for buffer_size in [0, 1023, i32::MAX as u32 + 1] {
        check::<TokioService>(io_config(false, buffer_size), 1).await;
        #[cfg(not(windows))]
        check::<TokioService>(io_config(true, buffer_size), 1).await;
        #[cfg(windows)]
        check::<RioService>(io_config(true, buffer_size), 1).await;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE;

        let config = || io_config(true, 16 * 1024);
        for queue_size in [0, RIO_MAX_CQ_SIZE + 1] {
            let mut invalid = config();
            invalid.rio.as_mut().unwrap().queue_size = queue_size;
            check::<RioService>(invalid, 1).await;
        }
        for (max_buffers, low_watermark) in [(3, 0), (8, 9)] {
            let mut invalid = config();
            let settings = invalid.rio.as_mut().unwrap();
            settings.max_buffers = max_buffers;
            settings.low_watermark = low_watermark;
            check::<RioService>(invalid, 1).await;
        }
        for depth in [0, 1, 513] {
            let mut invalid = config();
            invalid.rio.as_mut().unwrap().depth = depth;
            check::<RioService>(invalid, 1).await;
        }
        let mut missing = config();
        missing.rio = None;
        check::<RioService>(missing, 1).await;
        let mut invalid = config();
        invalid.rio.as_mut().unwrap().completion_budget = 0;
        check::<RioService>(invalid, 1).await;
        check::<RioService>(config(), 0).await;
        if let Ok(limit) = u32::try_from(tokio::sync::Semaphore::MAX_PERMITS + 1) {
            check::<RioService>(config(), limit).await;
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn rio_starts_with_minimum_odd_typical_and_maximum_slot_counts() {
    timeout(Duration::from_secs(10), async {
        for depth in [2, 3, 64, 512] {
            let mut config = io_config(true, 1024);
            config.rio.as_mut().unwrap().depth = depth;
            let service = RioService::start(&config, 1).await.unwrap();
            service.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_creation_preserves_connection_and_stream_semantics() {
    async fn ensure_localhost_listener<S: Service>(service: &S, listener: &mut S::Listener) -> u16 {
        let preferred = tokio::net::lookup_host(("localhost", 0)).await.unwrap().next().unwrap();
        assert!(
            preferred.ip().is_loopback(),
            "localhost fixture must resolve to loopback"
        );
        let address = listener.local_addr().unwrap();
        if preferred.ip() == address.ip() {
            return address.port();
        }
        *listener = service.bind(preferred).await.unwrap();
        listener.local_addr().unwrap().port()
    }

    async fn check<S: Service>(service: &S, connector: impl Connector<Stream = S::Stream>) {
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let candidates = ["127.0.0.1:0".parse().unwrap(), address];
        let (client, peer) = tokio::join!(connector.connect(&candidates[..]), listener.accept());
        let mut client = client.unwrap();
        let (mut peer, source) = peer.unwrap();
        assert_eq!(source, client.local_addr().unwrap());
        assert_eq!(peer.local_addr().unwrap(), address);
        client.send_encoded(7, |out| out.put_array(*b"request")).await.unwrap();
        expect_protocol_bytes(&mut peer, b"request").await;
        peer.send_encoded(5, |out| out.put_array(*b"reply")).await.unwrap();
        drop(peer);
        expect_protocol_bytes(&mut client, b"reply").await;
        assert_eq!(
            client.receive_byte().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        drop(client);

        let port = ensure_localhost_listener(service, &mut listener).await;
        let (client, peer) = tokio::join!(connector.connect(("localhost", port)), listener.accept());
        assert_eq!(client.unwrap().local_addr().unwrap(), peer.unwrap().1);
    }
    timeout(Duration::from_secs(20), async {
        check(&service::<TokioService>(false).await, TokioConnector).await;
        #[cfg(not(windows))]
        check(&service::<TokioService>(true).await, TokioConnector).await;
        #[cfg(windows)]
        {
            let service = service::<RioService>(true).await;
            check(&service, service.standalone_connector()).await;
            service.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_rejects_empty_address_candidates() {
    async fn check(connector: impl Connector) {
        let result = connector.connect(&[] as &[SocketAddr]).await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
    }
    timeout(Duration::from_secs(20), async {
        check(TokioConnector).await;
        #[cfg(windows)]
        {
            let service = service::<RioService>(true).await;
            check(service.standalone_connector()).await;
            service.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_fails_when_all_candidates_are_unreachable() {
    async fn check(connector: impl Connector, candidates: &[SocketAddr]) {
        let result = connector.connect(candidates).await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::ConnectionRefused));
    }
    timeout(Duration::from_secs(20), async {
        // Reserve the client ports with established connections. On macOS, bound-only sockets silently drop SYNs.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connect_pair = async || {
            let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
            (client.unwrap(), accepted.unwrap().0)
        };
        let pairs = [connect_pair().await, connect_pair().await];
        let candidates = pairs.each_ref().map(|(client, _)| client.local_addr().unwrap());
        check(TokioConnector, &candidates).await;
        #[cfg(windows)]
        {
            let service = service::<RioService>(true).await;
            check(service.standalone_connector(), &candidates).await;
            service.shutdown().await.unwrap();
        }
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
            stream.send_encoded(7, |out| out.put_array(*b"request")).await.unwrap();
            expect_protocol_bytes(&mut stream, b"response").await;
            assert_eq!(
                stream.receive_byte().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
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
        let exchange_stream = async {
            stream.send_encoded(7, |out| out.put_array(*b"request")).await.unwrap();
            for message in payload.chunks(super::protocol::MAX_MESSAGE) {
                let (first, second) = message.split_at(message.len() / 2);
                stream
                    .send_encoded(message.len(), |out| {
                        out.put_slice(first);
                        out.put_slice(&[]);
                        out.put_slice(second);
                    })
                    .await
                    .unwrap();
            }

            stream
                .receive_exact(5, |bytes| assert_eq!(bytes, b"reply"))
                .await
                .unwrap();
            expect_protocol_bytes(&mut stream, &payload).await;
            expect_protocol_bytes(&mut stream, b"tail").await;
            let error = stream.receive_byte().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            let error = stream
                .receive_exact(4, |_| panic!("unexpected data"))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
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
