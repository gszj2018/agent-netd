use super::*;

use crate::acl::{HostRule, HostRules};

#[test]
fn selects_route_using_the_original_host_type_and_exclude_rules() {
    let mut config = UpstreamConfig {
        socks: None,
        auth: None,
        exclude: HostRules::new(vec![
            HostRule::domain("exact.example").unwrap(),
            HostRule::domain(".suffix.example").unwrap(),
            HostRule::domain("*.wild.example").unwrap(),
            HostRule::cidr("192.0.2.0/24").unwrap(),
            HostRule::cidr("2001:db8::1").unwrap(),
        ]),
    };
    let cases = [
        ("EXACT.EXAMPLE.:80", Route::Direct),
        ("sub.exact.example:80", Route::Upstream),
        ("suffix.example:80", Route::Direct),
        ("deep.sub.suffix.example:80", Route::Direct),
        ("notsuffix.example:80", Route::Upstream),
        ("wild.example:80", Route::Upstream),
        ("sub.wild.example:80", Route::Direct),
        ("deep.sub.wild.example:80", Route::Upstream),
        ("192.0.2.255:80", Route::Direct),
        ("192.0.3.0:80", Route::Upstream),
        ("[2001:db8::1]:80", Route::Direct),
        ("[2001:db8::2]:80", Route::Upstream),
        ("[::ffff:192.0.2.1]:80", Route::Upstream),
    ];
    for (target, _) in cases {
        let target = Destination::parse_endpoint(target).unwrap();
        assert_eq!(select_route(&config, &target.host).kind(), Route::Direct);
        assert_eq!(udp_route(&config, &target.host), Route::Direct);
    }
    config.socks = Some(Destination::parse_endpoint("127.0.0.1:1081").unwrap());
    for (target, expected) in cases {
        let target = Destination::parse_endpoint(target).unwrap();
        let route = select_route(&config, &target.host);
        assert_eq!(route.kind(), expected);
        assert_eq!(udp_route(&config, &target.host), expected);
        if let SelectedRoute::Upstream { server, auth } = route {
            assert_eq!(Some(&server), config.socks.as_ref());
            assert!(auth.is_none());
        }
    }
}
