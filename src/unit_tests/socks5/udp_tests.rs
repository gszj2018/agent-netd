use super::*;

#[test]
fn udp_framing_round_trips_typed_destinations_and_payload() {
    for address in [
        "127.0.0.1:1234",
        "[::1]:1234",
        "Example.COM.:1234",
        "[::ffff:127.0.0.1]:1234",
    ] {
        let target = Destination::parse_endpoint(address).unwrap();
        for payload in [b"".as_slice(), b"\x00\xff\x01"] {
            let packet = encode(&target, payload, 65507).unwrap();
            assert_eq!(encode(&target, payload, packet.len()).unwrap(), packet);
            assert!(encode(&target, payload, packet.len() - 1).is_none());
            let (decoded, decoded_payload) = decode(&packet).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(decoded_payload, payload);
            let header_len = packet.len() - payload.len();
            for length in 0..header_len {
                assert!(decode(&packet[..length]).is_none());
            }
        }
    }
    let (target, payload) = decode(b"\x00\x00\x00\x03\x0cEXAMPLE.COM.\x00\x50x").unwrap();
    assert_eq!(target, Destination::parse_endpoint("example.com:80").unwrap());
    assert_eq!(payload, b"x");
}

#[test]
fn textual_ips_decode_and_reencode_like_binary_addresses() {
    for (text, endpoint, atyp) in [
        ("192.0.2.1", "192.0.2.1:80", 1),
        ("2001:db8::1", "[2001:db8::1]:80", 4),
        ("::ffff:c000:201", "[::ffff:192.0.2.1]:80", 4),
    ] {
        let packet = [&[0, 0, 0, 3, text.len() as u8][..], text.as_bytes(), b"\x00\x50data"].concat();
        let (target, payload) = decode(&packet).unwrap();
        assert_eq!(target, Destination::parse_endpoint(endpoint).unwrap());
        assert_eq!(payload, b"data");
        assert_eq!(encode(&target, payload, 65507).unwrap()[3], atyp);
    }
}

#[test]
fn invalid_datagrams_and_size_boundaries() {
    for text in [
        "127.1",
        "2130706433",
        "0x7f000001",
        "127.0.0.01",
        "127.0.0.1.",
        "[::1]",
        "fe80::1%2",
        " ::1",
    ] {
        let packet = [&[0, 0, 0, 3, text.len() as u8][..], text.as_bytes(), b"\x00\x50"].concat();
        assert!(decode(&packet).is_none(), "accepted invalid address {text:?}");
    }
    for packet in [
        b"\x01\x00\x00\x01\x7f\x00\x00\x01\x00\x50".as_slice(),
        b"\x00\x01\x00\x01\x7f\x00\x00\x01\x00\x50",
        b"\x00\x00\x01\x01\x7f\x00\x00\x01\x00\x50",
        b"\x00\x00\x80\x01\x7f\x00\x00\x01\x00\x50",
        b"\x00\x00\x00\x05\x7f\x00\x00\x01\x00\x50",
        b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x00",
        b"\x00\x00\x00\x03\x00\x00\x50",
        b"\x00\x00\x00\x03\x01\xff\x00\x50",
        b"\x00\x00\x00\x03\x09",
    ] {
        assert!(decode(packet).is_none(), "accepted invalid datagram {packet:?}");
    }
    let target = Destination::parse_endpoint("127.0.0.1:80").unwrap();
    let payload = vec![42; 65507 - 10];
    let mut packet = encode(&target, &payload, 65507).unwrap();
    assert_eq!(decode(&packet).unwrap().1, payload);
    assert!(encode(&target, &payload, 65506).is_none());
    assert!(encode(&target, b"", 9).is_none());
    packet.resize(65528, 0);
    assert!(decode(&packet).is_none());
}
