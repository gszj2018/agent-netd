use super::*;

#[test]
fn normalizes_domain_names() {
    assert_eq!(
        DomainName::parse("API.Example.COM.").unwrap().as_str(),
        "api.example.com"
    );
    assert_eq!(
        DomainName::parse("xn--bcher-kva.example").unwrap().as_str(),
        "xn--bcher-kva.example"
    );
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(DomainName::parse(&format!("{name}.")).unwrap().as_str(), name);
    assert!(DomainName::parse(&format!("{name}b")).is_err());
    assert!(DomainName::parse(&"a".repeat(64)).is_err());
}

#[test]
fn rejects_invalid_domain_forms() {
    for invalid in [
        "",
        ".",
        "a..example",
        "example..",
        "*.example",
        ".example",
        "-example",
        "example-",
        "a_b.example",
        "例.example",
        "a\0b",
        "a b",
        "127.0.0.1",
        "127.0.0.1.",
        "127.1",
        "2130706433",
        "0x7f000001",
        "::1",
        "::ffff:127.0.0.1",
        "[::1]",
    ] {
        assert!(
            matches!(DomainName::parse(invalid), Err(Error::Address(_))),
            "{invalid:?}"
        );
    }
}

#[test]
fn canonical_addresses_convert_only_ipv4_mapped_ipv6() {
    for (input, expected) in [
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("192.0.2.1", "192.0.2.1"),
        ("::192.0.2.1", "::192.0.2.1"),
        ("::1", "::1"),
        ("::", "::"),
    ] {
        assert_eq!(
            Host::Ip(input.parse().unwrap()).into_canonical(),
            Host::Ip(expected.parse().unwrap())
        );
    }
    let domain = Host::Domain(DomainName::parse("example.com").unwrap());
    assert_eq!(domain.clone().into_canonical(), domain);
    for (input, expected) in [
        ("[::ffff:192.0.2.1]:443", "192.0.2.1:443"),
        ("192.0.2.1:443", "192.0.2.1:443"),
        ("[fe80::1%2]:443", "[fe80::1%2]:443"),
        ("[::1]:443", "[::1]:443"),
    ] {
        assert_eq!(
            input.parse::<SocketAddr>().unwrap().into_canonical(),
            expected.parse().unwrap()
        );
    }
}

#[test]
fn endpoint_preserves_address_family_and_validates_port() {
    assert_eq!(
        Destination::parse_endpoint("Api.Example:443").unwrap().host,
        Host::Domain(DomainName::parse("api.example").unwrap())
    );
    assert_eq!(
        Destination::parse_endpoint("[::ffff:192.0.2.1]:443").unwrap().host,
        Host::Ip("::ffff:192.0.2.1".parse().unwrap())
    );
    for invalid in [
        "example",
        "example:0",
        "example:65536",
        "example:-1",
        "::1:443",
        "[fe80::1%2]:443",
    ] {
        assert!(
            matches!(Destination::parse_endpoint(invalid), Err(Error::Address(_))),
            "{invalid}"
        );
    }
}
