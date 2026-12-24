use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{tcp::TokioConnector, unit_test_kit::support::expect_protocol_bytes};

use super::*;

async fn negotiate(
    listener: &TcpListener,
    relay: SocketAddr,
) -> (Result<UpstreamAssociation<TcpStream>, ConnectError>, TcpStream) {
    let address = listener.local_addr().unwrap();
    let server = Destination::new(Host::Ip(address.ip()), address.port()).unwrap();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        expect_protocol_bytes(&mut stream, &[5, 1, 0]).await;
        stream.write_all(&[5, 0]).await.unwrap();
        // The advertised unknown source follows the TCP family, not the relay in the reply.
        let mut request = if address.is_ipv4() {
            vec![5, 3, 0, 1]
        } else {
            vec![5, 3, 0, 4]
        };
        request.resize(if address.is_ipv4() { 10 } else { 22 }, 0);
        expect_protocol_bytes(&mut stream, &request).await;
        let mut reply = vec![5, 0, 0];
        match relay.ip() {
            IpAddr::V4(ip) => {
                reply.push(1);
                reply.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                reply.push(4);
                reply.extend(ip.octets());
            }
        }
        reply.extend(relay.port().to_be_bytes());
        stream.write_all(&reply).await.unwrap();
        stream
    };
    tokio::join!(associate(&server, None, &TokioConnector), peer)
}

#[tokio::test]
async fn invalid_relay_addresses_release_the_control_connection() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for ip in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            let relay = SocketAddr::new(ip.parse().unwrap(), 1080);
            let (result, mut peer) = negotiate(&listener, relay).await;
            assert!(matches!(result, Err(ConnectError::Protocol(_))), "{relay}");
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .expect("invalid UDP relay deadline");
}

#[tokio::test]
async fn ipv6_upstream_uses_an_unspecified_source_and_connects_to_the_returned_relay() {
    let (Ok(listener), Ok(remote)) = (TcpListener::bind("[::1]:0").await, UdpSocket::bind("[::1]:0").await) else {
        eprintln!("IPv6 loopback not available");
        return;
    };
    timeout(Duration::from_secs(5), async {
        let relay = remote.local_addr().unwrap();
        let (result, mut peer) = negotiate(&listener, relay).await;
        let path = result.unwrap();
        assert_eq!(path.relay, relay);
        assert_eq!(path.socket.peer_addr().unwrap(), relay);
        path.socket.send(b"probe").await.unwrap();
        let mut buffer = [0; 32];
        let (length, source) = remote.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"probe");
        assert_eq!(source.ip(), Ipv6Addr::LOCALHOST);
        remote.send_to(b"reply", source).await.unwrap();
        let length = path.socket.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"reply");
        drop(path);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("IPv6 UDP relay deadline");
}
