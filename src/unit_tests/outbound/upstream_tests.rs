use super::*;

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};

use crate::{destination::Host, unit_test_kit::support::ProtocolIo};

fn credentials() -> UpstreamAuth {
    serde_json::from_value(serde_json::json!({"username": "mock-user", "password": "mock-password"})).unwrap()
}

#[tokio::test]
async fn connects_with_both_methods_and_all_address_types_without_reading_payload() {
    let cases = [
        ("192.0.2.1:443", vec![1, 192, 0, 2, 1]),
        ("EXAMPLE.NET.:443", [vec![3, 11], b"example.net".to_vec()].concat()),
        (
            "[::ffff:192.0.2.1]:443",
            [
                vec![4],
                "::ffff:192.0.2.1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
            ]
            .concat(),
        ),
    ];
    for (target, address) in cases {
        for authenticated in [false, true] {
            timeout(Duration::from_secs(2), async {
                let target = Destination::parse_endpoint(target).unwrap();
                let auth = credentials();
                let (mut client, mut server) = duplex(1024);
                let peer = async {
                    let method = if authenticated { 2 } else { 0 };
                    let mut greeting = [0; 3];
                    server.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting, [5, 1, method]);
                    server.write_all(&[5, method]).await.unwrap();
                    if authenticated {
                        let expected = b"\x01\x09mock-user\x0dmock-password";
                        let mut packet = vec![0; expected.len()];
                        server.read_exact(&mut packet).await.unwrap();
                        assert_eq!(packet, expected);
                        server.write_all(&[1, 0]).await.unwrap();
                    }
                    let expected = [vec![5, 1, 0], address.clone(), vec![1, 187]].concat();
                    let mut packet = vec![0; expected.len()];
                    server.read_exact(&mut packet).await.unwrap();
                    assert_eq!(packet, expected);
                    server
                        .write_all(b"\x05\x00\x00\x03\x0bbound.local\x00\x00payload")
                        .await
                        .unwrap();
                };
                let (result, ()) = tokio::join!(connect(&mut client, &target, authenticated.then_some(&auth)), peer);
                let bound = result.unwrap();
                assert_eq!(
                    bound.host,
                    Host::Domain(crate::destination::DomainName::parse("bound.local").unwrap())
                );
                assert_eq!(bound.port, 0);
                let mut payload = [0; 7];
                client.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"payload");
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn textual_bound_ip_preserves_the_upstream_address_family() {
    let mut stream = ProtocolIo::new(b"\x05\x00\x05\x00\x00\x03\x10::ffff:192.0.2.1\x12\x34payload", 3);
    let target = Destination::parse_endpoint("example.net:443").unwrap();
    let bound = connect(&mut stream, &target, None).await.unwrap();
    assert_eq!(
        bound,
        Endpoint::from("[::ffff:192.0.2.1]:4660".parse::<std::net::SocketAddr>().unwrap())
    );
    assert_eq!(stream.input, b"payload");
}

#[tokio::test]
async fn authenticated_handshake_gathers_each_message_and_handles_short_operations() {
    async fn check(auth: &UpstreamAuth, auth_packet: &[u8], limit: usize) {
        let mut stream = ProtocolIo::new(b"\x05\x02\x01\x00\x05\x00\x00\x03\x0bbound.local\x00\x00payload", limit);
        let target = Destination::parse_endpoint("example.net:443").unwrap();
        let bound = connect(&mut stream, &target, Some(auth)).await.unwrap();
        assert_eq!(
            bound,
            Endpoint {
                host: Host::Domain(crate::destination::DomainName::parse("bound.local").unwrap()),
                port: 0,
            }
        );
        assert_eq!(stream.input, b"payload");

        let expected = [
            b"\x05\x01\x02".as_slice(),
            auth_packet,
            b"\x05\x01\x00\x03\x0bexample.net\x01\xbb",
        ];
        assert_eq!(stream.output, expected.concat());
        let greeting = expected[0].len();
        let authenticated = greeting + expected[1].len();
        let written = &stream.written_before_byte;
        assert_eq!(written[..2], [greeting; 2]);
        assert_eq!(written[2..4], [authenticated; 2]);
        assert!(written[4..].iter().all(|&n| n == stream.output.len()));
        if expected.iter().all(|packet| packet.len() <= limit) {
            // RFC 1929 gathers the two length prefixes and the two borrowed credential fields.
            let (_, fields) = stream
                .gathered
                .iter()
                .find(|(range, _)| *range == (greeting..authenticated))
                .unwrap();
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[1], auth.username.as_ptr().addr());
            assert_eq!(fields[3], auth.password.expose_secret().as_ptr().addr());
            let command = authenticated..stream.output.len();
            let Host::Domain(name) = &target.host else {
                unreachable!()
            };
            let (_, fields) = stream.gathered.iter().find(|(range, _)| *range == command).unwrap();
            assert!(fields.contains(&name.as_str().as_ptr().addr()));
        }
    }

    let auth = credentials();
    for limit in [1, 2, 3, 1024] {
        check(&auth, b"\x01\x09mock-user\x0dmock-password", limit).await;
    }

    let maximum =
        serde_json::from_value(serde_json::json!({"username": "u".repeat(255), "password": "p".repeat(255)})).unwrap();
    let packet = [b"\x01\xff".as_slice(), &[b'u'; 255], &[255], &[b'p'; 255]].concat();
    for limit in [31, packet.len()] {
        check(&maximum, &packet, limit).await;
    }
}

#[tokio::test]
async fn authenticated_udp_associate_uses_the_same_negotiation_and_reply_framing() {
    timeout(Duration::from_secs(2), async {
        let (mut client, mut server) = duplex(1024);
        let auth = credentials();
        let source = Endpoint::from("[::]:0".parse::<std::net::SocketAddr>().unwrap());
        let peer = async {
            let mut greeting = [0; 3];
            server.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            server.write_all(&[5, 2]).await.unwrap();
            let expected = b"\x01\x09mock-user\x0dmock-password";
            let mut packet = vec![0; expected.len()];
            server.read_exact(&mut packet).await.unwrap();
            assert_eq!(packet, expected);
            server.write_all(&[1, 0]).await.unwrap();
            let mut request = [0; 22];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 3, 0, 4]);
            assert_eq!(&request[4..], &[0; 18]);
            server.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34]).await.unwrap();
        };
        let (result, ()) = tokio::join!(associate(&mut client, &source, Some(&auth)), peer);
        assert_eq!(
            result.unwrap(),
            Endpoint::from("127.0.0.1:4660".parse::<std::net::SocketAddr>().unwrap())
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_wrong_method_or_authentication_failure_without_sending_connect() {
    for (authenticated, selection, auth_response) in [
        (false, [5, 2], None),
        (false, [5, 255], None),
        (true, [5, 0], None),
        (true, [4, 2], None),
        (true, [5, 2], Some([1, 1])),
        (true, [5, 2], Some([5, 0])),
    ] {
        timeout(Duration::from_secs(2), async {
            let (mut client, mut server) = duplex(1024);
            let target = Destination::parse_endpoint("example.net:80").unwrap();
            let auth = credentials();
            let peer = async {
                let mut greeting = [0; 3];
                server.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, if authenticated { 2 } else { 0 }]);
                server.write_all(&selection).await.unwrap();
                if let Some(response) = auth_response {
                    let mut packet = [0; 25];
                    server.read_exact(&mut packet).await.unwrap();
                    server.write_all(&response).await.unwrap();
                }
            };
            let (result, ()) = tokio::join!(connect(&mut client, &target, authenticated.then_some(&auth)), peer);
            let error = result.unwrap_err();
            assert!(matches!(error, ConnectError::Protocol(_)));
            assert_eq!(error.reply(), Reply::GeneralFailure);
            drop(client);
            let mut remaining = Vec::new();
            server.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn validates_complete_connect_responses_and_preserves_known_failure_replies() {
    let mut cases = vec![
        (vec![4, 0, 0, 1, 0, 0, 0, 0, 0, 0], Reply::GeneralFailure),
        (vec![5, 0, 1, 1, 0, 0, 0, 0, 0, 0], Reply::GeneralFailure),
        (vec![5, 9, 0, 1, 0, 0, 0, 0, 0, 0], Reply::GeneralFailure),
        (vec![5, 0, 0], Reply::GeneralFailure),
        (vec![5, 0, 0, 9], Reply::GeneralFailure),
        (vec![5, 0, 0, 3, 0, 0, 0], Reply::GeneralFailure),
        (vec![5, 0, 0, 3, 1, 255, 0, 0], Reply::GeneralFailure),
        (vec![5, 0, 0, 4, 0, 0], Reply::GeneralFailure),
        (vec![5, 5, 0, 1, 0], Reply::GeneralFailure),
        (
            b"\x05\x05\x00\x03\x070.0.0.0\x00\x00".to_vec(),
            Reply::ConnectionRefused,
        ),
    ];
    for reply in 1..=8 {
        cases.push((vec![5, reply, 0, 1, 0, 0, 0, 0, 0, 0], Reply::from_byte(reply).unwrap()));
    }
    for (packet, expected) in cases {
        timeout(Duration::from_secs(2), async {
            let (mut client, mut server) = duplex(1024);
            let target = Destination::parse_endpoint("192.0.2.1:80").unwrap();
            let peer = async {
                let mut greeting = [0; 3];
                server.read_exact(&mut greeting).await.unwrap();
                server.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&packet).await.unwrap();
                server.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(connect(&mut client, &target, None), peer);
            assert_eq!(result.unwrap_err().reply(), expected, "response: {packet:?}");
        })
        .await
        .unwrap();
    }
}
