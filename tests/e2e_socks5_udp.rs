use std::{net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::timeout,
};

use support::socks5::Server;

mod support;

#[tokio::test]
async fn udp_service_lifecycle() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let server = Server::start(&root, |main, policy| {
        main["limits"]["max_udp_associations"] = 1.into();
        policy["udp"]["enabled"] = true.into();
    })
    .await;
    #[cfg(unix)]
    let mut server = server;
    timeout(Duration::from_secs(15), async {
        let mut control = server.connect().await;
        control
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        assert_eq!(control.read_u16().await.unwrap(), 0x0500);
        let mut reply = [0; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
        let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
        assert_ne!(relay.port(), 0);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend(target.local_addr().unwrap().port().to_be_bytes());
        packet.extend(b"fixture UDP payload");
        client.send_to(&packet, relay).await.unwrap();
        let mut buf = [0; 128];
        let (length, source) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..length], b"fixture UDP payload");
        target.send_to(&buf[..length], source).await.unwrap();
        let (length, source) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(source, relay);
        assert_eq!(&buf[..length], packet);

        // A UDP association consumes its own limit, independent of the TCP limit.
        let mut excess = server.connect().await;
        excess
            .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        assert_eq!(excess.read_u16().await.unwrap(), 0x0500);
        excess.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 1);
        server
            .wait_for_end(excess.local_addr().unwrap(), "resource_limit")
            .await;
        let peer = control.local_addr().unwrap();
        #[cfg(unix)]
        {
            server.stop().await;
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        }
        #[cfg(not(unix))]
        control.shutdown().await.unwrap();
        let end = server
            .wait_for_end(peer, if cfg!(unix) { "shutdown" } else { "completed" })
            .await;
        assert_eq!(end["command"], "udp_associate");
        assert_eq!(end["bytes"]["client_to_target"], b"fixture UDP payload".len());
        assert_eq!(end["bytes"]["target_to_client"], b"fixture UDP payload".len());
        let records = server.records();
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_association" && r["session_id"] == end["session_id"])
        );
        assert!(
            records
                .iter()
                .any(|r| r["event"] == "udp_decision" && r["route"] == "direct")
        );
        assert!(!serde_json::to_string(&records).unwrap().contains("fixture UDP payload"));
    })
    .await
    .unwrap();
}
