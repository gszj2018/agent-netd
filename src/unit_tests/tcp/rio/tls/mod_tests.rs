use std::{
    io,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use rustls::version;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{
    relay::TransferStats,
    tcp::{Listener, ProtocolRead, RioService, Service, Session, tls::Backend},
    unit_test_kit::support::{
        io_config,
        tls::{DOMAIN, configs},
    },
};

use super::RioTls;

#[tokio::test]
async fn rio_tls_uses_both_registered_directions_and_drains_after_cancellation() {
    timeout(Duration::from_secs(30), async {
        for (capacity, version) in [
            (1024, &version::TLS13),
            (32768, &version::TLS12),
            (32768, &version::TLS13),
            (131072, &version::TLS13),
        ] {
            let mut config = io_config(true, capacity);
            let rio = config.rio.as_mut().unwrap();
            rio.depth = 8;
            rio.max_buffers = 4;
            rio.low_watermark = 4;
            let service = RioService::start(&config, 2).await.unwrap();
            let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let address = Listener::local_addr(&listener).unwrap();
            for cancel in [true, false] {
                let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
                let mut client = client.unwrap();
                let (mut server, _) = accepted.unwrap();
                let mut downstream = service.session(&server);
                let (client_config, server_config) = configs(version);
                let connector = TlsConnector::from(client_config);
                // Start the ClientHello immediately after the protocol field, before the server prepares TLS.
                client.write_all(b"ready").await.unwrap();
                let (client, server_tls) = tokio::join!(
                    biased;
                    connector.connect(DOMAIN.try_into().unwrap(), client),
                    async {
                        server.receive_exact(5, |bytes| assert_eq!(bytes, b"ready")).await.unwrap();
                        RioTls::prepare(&mut server).await.unwrap();
                        RioTls::accept(&mut server, server_config).await
                    },
                );
                let mut client = client.unwrap();
                let (mut server_tls, h2) = server_tls.unwrap();
                assert!(h2);
                assert_eq!(client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let mut byte = [0];
                assert!(
                    pin!(server_tls.read(&mut byte))
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                server_tls.write_all(b"reply").await.unwrap();
                if !cancel {
                    server_tls.flush().await.unwrap();
                    let mut reply = [0; 5];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"reply");
                    let length = if capacity == 131072 { 524303 } else { 65539 };
                    let payload: Vec<u8> = (0..length).map(|n| (n % 251) as u8).collect();
                    let reverse: Vec<u8> = payload.iter().rev().copied().collect();
                    let (mut client_read, mut client_write) = tokio::io::split(&mut client);
                    let (mut server_read, mut server_write) = tokio::io::split(&mut server_tls);
                    let send = async {
                        client_write.write_all(&payload).await.unwrap();
                        client_write.shutdown().await.unwrap();
                    };
                    let receive = async {
                        let mut bytes = Vec::new();
                        server_read.read_to_end(&mut bytes).await.unwrap();
                        assert_eq!(bytes, payload);
                    };
                    let respond = async {
                        let parts = [io::IoSlice::new(&reverse[..9]), io::IoSlice::new(&reverse[9..])];
                        let accepted = server_write.write_vectored(&parts).await.unwrap();
                        if capacity == 131072 {
                            assert_eq!(accepted, 65536);
                        }
                        server_write.write_all(&reverse[accepted..]).await.unwrap();
                        server_write.flush().await.unwrap();
                    };
                    let mut bytes = vec![0; reverse.len()];
                    let (_, _, _, result) = tokio::join!(send, receive, respond, client_read.read_exact(&mut bytes));
                    result.unwrap();
                    assert_eq!(bytes, reverse);
                    server_write.shutdown().await.unwrap();
                    assert_eq!(client_read.read(&mut byte).await.unwrap(), 0);
                }
                drop(server_tls);
                let state = std::sync::Arc::downgrade(&server.io);
                drop(server);
                downstream.finish(&mut TransferStats::default()).await.unwrap();
                drop(client);
                // Session completion may precede the return of all four registrations.
                while state.strong_count() != 0 {
                    tokio::task::yield_now().await;
                }
            }
            drop(listener);
            service.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}
