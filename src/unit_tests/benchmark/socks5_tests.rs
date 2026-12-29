use std::time::Duration;

use tokio::{io::duplex, time::timeout};

use super::*;

async fn exchange(target: &str, reply: &[u8]) -> (io::Result<()>, Vec<u8>, Vec<u8>) {
    let target = Destination::parse_endpoint(target).unwrap();
    let (mut client, mut proxy) = duplex(512);
    proxy.write_all(reply).await.unwrap();
    proxy.shutdown().await.unwrap();
    let result = handshake(&mut client, &target).await;
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    let mut remaining = Vec::new();
    proxy.read_to_end(&mut request).await.unwrap();
    client.read_to_end(&mut remaining).await.unwrap();
    (result, request, remaining)
}

#[tokio::test]
async fn connect_encodes_each_target_and_preserves_payload_after_bound_address() {
    timeout(Duration::from_secs(3), async {
        for (target, address) in [
            ("127.0.0.1:9000", vec![1, 127, 0, 0, 1]),
            ("[::1]:9000", vec![4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ("test:9000", vec![3, 4, b't', b'e', b's', b't']),
        ] {
            let mut reply = vec![5, 0, 5, 0, 0];
            reply.extend_from_slice(&address);
            reply.extend_from_slice(&[0, 0, 42, 43]);
            let (result, request, remaining) = exchange(target, &reply).await;
            result.unwrap();
            let mut expected = vec![5, 1, 0, 5, 1, 0];
            expected.extend_from_slice(&address);
            expected.extend_from_slice(&9000u16.to_be_bytes());
            assert_eq!(request, expected);
            assert_eq!(remaining, [42, 43]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_authentication_failures_and_invalid_or_truncated_replies() {
    timeout(Duration::from_secs(3), async {
        for method in [&[5][..], &[5, 2], &[5, 255], &[4, 0]] {
            let (result, request, _) = exchange("test:9000", method).await;
            assert!(result.is_err());
            assert_eq!(request, [5, 1, 0]);
        }
        for response in [
            &[4, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
            &[5, 0, 1, 1, 0, 0, 0, 0, 0, 0],
            &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
            &[5, 0, 0],
            &[5, 0, 0, 9],
            &[5, 0, 0, 3],
            &[5, 0, 0, 3, 1, b'!', 0, 0],
            &[5, 0, 0, 1, 127, 0, 0, 1, 0],
        ] {
            let reply = [&[5, 0][..], response].concat();
            let (result, _, _) = exchange("test:9000", &reply).await;
            assert!(result.is_err(), "{response:?}");
        }
    })
    .await
    .unwrap();
}
