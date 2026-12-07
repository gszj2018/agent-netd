use super::*;

#[test]
fn mapped_tcp_peer_uses_ipv4_source_constraints() {
    let peer = "[::ffff:127.0.0.1]:4000".parse().unwrap();
    for ip in ["127.0.0.1", "0.0.0.0"] {
        let request = Endpoint {
            host: Host::Ip(ip.parse().unwrap()),
            port: 1234,
        };
        assert_eq!(client_source(peer, &request), Some("127.0.0.1:1234".parse().unwrap()));
    }
    for ip in ["127.0.0.2", "::", "::1"] {
        let request = Endpoint {
            host: Host::Ip(ip.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
    }
}

#[test]
fn client_source_uses_tcp_peer_and_requires_matching_family() {
    for (peer, unspecified, other) in [
        ("127.0.0.1:4000", "0.0.0.0", "127.0.0.2"),
        ("[::1]:4000", "::", "2001:db8::1"),
    ] {
        let peer: SocketAddr = peer.parse().unwrap();
        for ip in [peer.ip(), unspecified.parse().unwrap()] {
            let request = Endpoint {
                host: Host::Ip(ip),
                port: 1234,
            };
            assert_eq!(client_source(peer, &request), Some(SocketAddr::new(peer.ip(), 1234)));
        }
        let request = Endpoint {
            host: Host::Ip(other.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
        let request = Endpoint {
            host: Host::Ip(if peer.is_ipv4() { "::" } else { "0.0.0.0" }.parse().unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
        let request = Endpoint {
            host: Host::Domain(crate::destination::DomainName::parse("localhost").unwrap()),
            port: 0,
        };
        assert!(client_source(peer, &request).is_none());
    }
}
