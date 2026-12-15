use std::{
    io,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use hyper_util::client::legacy::connect::Connection;
use rustls::version;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use crate::{
    relay::TransferStats,
    tcp::{Connector, Listener, ProtocolRead, ProtocolWrite, RioService, Service, Session, tls::Backend},
    unit_test_kit::support::{
        io_config,
        tls::{DOMAIN, configs},
    },
};

use super::{RioBuffers, RioTls, unbuffered};

#[tokio::test]
async fn rio_tls_uses_both_registered_directions_and_drains_after_cancellation() {
    timeout(Duration::from_secs(30), async {
        for (capacity, blocks) in [(113, 10), (32768, 4), (32768, 10), (131072, 10)] {
            let mut config = io_config(true, capacity);
            let rio = config.rio.as_mut().unwrap();
            rio.depth = 4;
            rio.max_buffers = blocks;
            let service = RioService::start(&config, 2).await.unwrap();
            let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let address = Listener::local_addr(&listener).unwrap();
            for cancel in [true, false] {
                let mut upstream = service.session();
                let mut downstream = service.session();
                let (client, accepted) = tokio::join!(upstream.connector().connect(address), listener.accept());
                let mut client = client.unwrap();
                let (mut server, _) = accepted.unwrap();
                downstream.track_downstream(&server);
                client.send_segments(&mut [io::IoSlice::new(b"ready")]).await.unwrap();
                client.flush_writes().await.unwrap();
                server
                    .receive_exact(5, |bytes| assert_eq!(bytes, b"ready"))
                    .await
                    .unwrap();
                let (client_config, server_config) = configs(&version::TLS13);
                let (client, server_tls) = tokio::join!(
                    unbuffered::connect(
                        RioBuffers::new(client).unwrap(),
                        client_config,
                        DOMAIN.try_into().unwrap()
                    ),
                    RioTls::accept(&mut server, server_config),
                );
                let mut client = client.unwrap();
                let (mut server_tls, h2) = server_tls.unwrap();
                assert!(h2 && client.connected().is_negotiated_h2());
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
                        let parts = [io::IoSlice::new(&payload[..9]), io::IoSlice::new(&payload[9..])];
                        let accepted = client_write.write_vectored(&parts).await.unwrap();
                        if capacity == 131072 {
                            assert_eq!(accepted, 65536);
                        }
                        client_write.write_all(&payload[accepted..]).await.unwrap();
                        client_write.shutdown().await.unwrap();
                    };
                    let receive = async {
                        let mut bytes = Vec::new();
                        server_read.read_to_end(&mut bytes).await.unwrap();
                        assert_eq!(bytes, payload);
                    };
                    let respond = async {
                        server_write.write_all(&reverse).await.unwrap();
                        server_write.flush().await.unwrap();
                    };
                    let mut bytes = vec![0; reverse.len()];
                    let (_, _, _, result) = tokio::join!(send, receive, respond, client_read.read_exact(&mut bytes));
                    result.unwrap();
                    assert_eq!(bytes, reverse);
                    server_write.shutdown().await.unwrap();
                    assert_eq!(client_read.read(&mut byte).await.unwrap(), 0);
                }
                drop((client, server_tls));
                drop(server);
                downstream.finish(&mut TransferStats::default()).await.unwrap();
                upstream.finish(&mut TransferStats::default()).await.unwrap();
            }
            drop(listener);
            service.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}
