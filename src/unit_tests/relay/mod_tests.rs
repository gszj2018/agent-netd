use super::*;

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};

#[tokio::test]
async fn relay_preserves_half_close_and_counts_both_directions() {
    timeout(Duration::from_secs(5), async {
        let (mut client, mut downstream) = duplex(32);
        let (mut upstream, mut target) = duplex(32);
        let mut stats = TransferStats::default();
        let relay = transfer(&mut downstream, &mut upstream, &mut stats);
        let exchange = async {
            client.write_all(b"request").await.unwrap();
            client.shutdown().await.unwrap();
            let mut request = Vec::new();
            target.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");
            target.write_all(b"response after eof").await.unwrap();
            target.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response after eof");
        };
        let (result, ()) = tokio::join!(relay, exchange);
        result.unwrap();
        assert_eq!(stats.client_to_target, 7);
        assert_eq!(stats.target_to_client, 18);
    })
    .await
    .unwrap();
}

#[test]
fn connection_closed_classification_preserves_other_errors() {
    for (kind, closed) in [
        (io::ErrorKind::ConnectionReset, true),
        (io::ErrorKind::BrokenPipe, true),
        (io::ErrorKind::ConnectionAborted, true),
        (io::ErrorKind::NotConnected, false),
        (io::ErrorKind::TimedOut, false),
        (io::ErrorKind::WriteZero, false),
        (io::ErrorKind::UnexpectedEof, false),
        (io::ErrorKind::ConnectionRefused, false),
        (io::ErrorKind::Interrupted, false),
        (io::ErrorKind::Other, false),
    ] {
        assert_eq!(is_connection_closed(&kind.into()), closed, "{kind:?}");
    }
}

#[tokio::test]
async fn cancellation_preserves_partial_transfer_counts() {
    timeout(Duration::from_secs(5), async {
        let (mut client, mut downstream) = duplex(32);
        let (mut upstream, mut target) = duplex(32);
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
            result = transfer(&mut downstream, &mut upstream, &mut stats) => panic!("relay ended unexpectedly: {result:?}"),
            () = exchange => {},
        }
        assert_eq!(stats.client_to_target, 7);
        assert_eq!(stats.target_to_client, 5);
    })
    .await
    .unwrap();
}
