use super::*;

use std::{
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};

use crate::{destination::DomainName, unit_test_kit::support::ProtocolIo};

#[tokio::test]
async fn parses_typed_requests_without_consuming_application_bytes() {
    let cases = [
        (vec![1, 192, 0, 2, 1], Host::Ip("192.0.2.1".parse().unwrap())),
        (b"\x03\x09192.0.2.1".to_vec(), Host::Ip("192.0.2.1".parse().unwrap())),
        (
            b"\x03\x0b2001:db8::1".to_vec(),
            Host::Ip("2001:db8::1".parse().unwrap()),
        ),
        (
            b"\x03\x10::ffff:192.0.2.1".to_vec(),
            Host::Ip("192.0.2.1".parse().unwrap()),
        ),
        (
            {
                let mut address = vec![4];
                address.extend("::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap().octets());
                address
            },
            Host::Ip("192.0.2.1".parse().unwrap()),
        ),
        (
            {
                let mut address = vec![4];
                address.extend(Ipv6Addr::LOCALHOST.octets());
                address
            },
            Host::Ip(Ipv6Addr::LOCALHOST.into()),
        ),
        (
            {
                let mut address = vec![3, 12];
                address.extend(b"EXAMPLE.NET.");
                address
            },
            Host::Domain(DomainName::parse("example.net").unwrap()),
        ),
    ];
    for (address, expected) in cases {
        timeout(Duration::from_secs(2), async {
            let (mut client, mut server) = duplex(1024);
            let mut packet = vec![5, 2, 2, 0, 5, 1, 0];
            packet.extend(address);
            packet.extend([0x01, 0xbb]);
            packet.extend(b"application data");
            client.write_all(&packet).await.unwrap();
            let request = handshake(&mut server).await.unwrap();
            assert_eq!(request.command, Command::Connect);
            assert_eq!(request.host, expected);
            assert_eq!(request.port, 443);
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            let mut data = [0; 16];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"application data");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn handshake_reads_exact_address_fields_and_gathers_the_reply() {
    for limit in [1, 3, 1024] {
        let mut stream = ProtocolIo::new(b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.net\x01\xbbpayload", limit);
        let request = handshake(&mut stream).await.unwrap();
        assert_eq!(request.command, Command::Connect);
        assert_eq!(request.host, Host::Domain(DomainName::parse("example.net").unwrap()));
        assert_eq!(request.port, 443);
        assert_eq!(stream.input, b"payload");
        let address_reads: Vec<_> = (1..=13).rev().step_by(limit).collect();
        assert!(stream.reads.ends_with(&address_reads));

        let bound = Endpoint {
            host: Host::Domain(DomainName::parse("relay.local").unwrap()),
            port: 8080,
        };
        send_reply(&mut stream, Reply::Succeeded, Some(&bound)).await.unwrap();
        let expected = [b"\x05\x00".as_slice(), b"\x05\x00\x00\x03\x0brelay.local\x1f\x90"];
        assert_eq!(stream.output, expected.concat());
        let writes: usize = expected.iter().map(|message| message.len().div_ceil(limit)).sum();
        assert_eq!(stream.writes.len(), writes);
        let greeting_reads = 2usize.div_ceil(limit) + 1;
        assert!(stream.written_before_read[..greeting_reads].iter().all(|&n| n == 0));
        assert_eq!(stream.written_before_read[greeting_reads], 2);
        if limit == 1024 {
            assert_eq!(stream.writes, [1, 4]);
        }
    }
}

#[tokio::test]
async fn negotiation_rejects_invalid_and_incomplete_messages() {
    for (packet, expected) in [
        (vec![4, 1, 0], vec![]),
        (vec![5], vec![]),
        (vec![5, 0], vec![5, 255]),
        (vec![5, 1, 2], vec![5, 255]),
        (vec![5, 1], vec![]),
        (vec![5, 1, 0, 5, 1, 1, 1], vec![5, 0, 5, 1, 0, 1, 0, 0, 0, 0, 0, 0]),
        (vec![5, 1, 0, 5, 1, 0, 9], vec![5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0]),
        (
            vec![5, 1, 0, 5, 1, 0, 3, 1, 0xff, 0, 80],
            vec![5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
        (
            vec![5, 1, 0, 5, 1, 0, 3, 0, 0, 80],
            vec![5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
        (vec![5, 1, 0, 5, 1, 0, 3], vec![5, 0]),
        (vec![5, 1, 0, 5, 1, 0, 4, 0, 0], vec![5, 0]),
    ] {
        timeout(Duration::from_secs(2), async {
            let (mut client, mut server) = duplex(1024);
            client.write_all(&packet).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(handshake(&mut server).await.is_err());
            drop(server);
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected, "packet: {packet:?}");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn ipv6_success_reply_contains_bound_address() {
    let (mut client, mut server) = duplex(32);
    let bound = Endpoint::from("[2001:db8::42]:8080".parse::<SocketAddr>().unwrap());
    timeout(Duration::from_secs(2), async {
        send_reply(&mut server, Reply::Succeeded, Some(&bound)).await.unwrap();
        let mut packet = [0; 22];
        client.read_exact(&mut packet).await.unwrap();
        assert_eq!(&packet[..4], &[5, 0, 0, 4]);
        assert_eq!(&packet[4..20], &"2001:db8::42".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(&packet[20..], &8080u16.to_be_bytes());
    })
    .await
    .unwrap();
}
