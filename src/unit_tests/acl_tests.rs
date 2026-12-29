use super::*;

fn domain(name: &str) -> Host {
    Host::Domain(DomainName::parse(name).unwrap())
}

fn ip(address: &str) -> Host {
    Host::Ip(address.parse().unwrap())
}

#[test]
fn domain_matching_matrix() {
    let rules = ["example.com", ".example.com", "*.example.com"].map(|rule| DomainRule::parse(rule).unwrap());
    for (host, expected) in [
        ("Example.COM.", [true, true, false]),
        ("a.example.com", [false, true, true]),
        ("a.b.example.com", [false, true, false]),
        ("notexample.com", [false, false, false]),
        ("example.com.example.net", [false, false, false]),
    ] {
        let host = DomainName::parse(host).unwrap();
        assert_eq!(rules.each_ref().map(|r| r.matches(&host)), expected);
    }
}

#[test]
fn rejects_malformed_rules() {
    for invalid in [
        "*",
        "*.*.example.com",
        "example.*.com",
        "*.",
        ".",
        "..example.com",
        "a?.example.com",
        "[a-z].example.com",
        "^example.com$",
        "192.0.2.1",
    ] {
        assert!(matches!(DomainRule::parse(invalid), Err(Error::Rule(_))), "{invalid}");
    }
}

#[test]
fn cidr_boundaries_and_address_types() {
    let rules = HostRules::new(vec![
        HostRule::cidr("192.0.2.63/26").unwrap(),
        HostRule::cidr("2001:db8:abcd::1/48").unwrap(),
    ]);
    for allowed in [
        "192.0.2.0",
        "192.0.2.63",
        "2001:db8:abcd::",
        "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(rules.matches(&ip(allowed)), "{allowed}");
    }
    for denied in [
        "192.0.2.64",
        "192.0.1.255",
        "::ffff:192.0.2.1",
        "2001:db8:abce::",
        "2001:db8:abcc:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(!rules.matches(&ip(denied)), "{denied}");
    }
    assert!(!rules.matches(&domain("api.example.com")));
    assert!(
        Cidr::parse("1.2.3.4/0")
            .unwrap()
            .matches("203.0.113.11".parse().unwrap())
    );
    assert!(Cidr::parse("::1/0").unwrap().matches("2001:db8::".parse().unwrap()));
    for invalid in [
        "1.2.3.4/33",
        "1.2.3.4/4294967296",
        "::/129",
        "::/-1",
        "1.2.3.4/",
        "abc/12",
        "::/+12",
        "192.0.2",
        "example.com",
    ] {
        assert!(matches!(Cidr::parse(invalid), Err(Error::Rule(_))), "{invalid}");
    }
}

#[test]
fn canonical_targets_match_ipv4_rules_without_converting_configured_cidrs() {
    let mapped = ip("::ffff:192.0.2.1");
    let target = mapped.clone().into_canonical();
    for input in ["::ffff:192.0.2.0/120", "::ffff:192.0.2.1", "::/0"] {
        let rule = HostRule::cidr(input).unwrap();
        assert!(rule.matches(&mapped));
        assert!(!rule.matches(&target));
    }
    let rules = HostRules::new(vec![HostRule::cidr("192.0.2.0/24").unwrap()]);
    assert!(rules.matches(&target));
    let policy = AccessPolicy::new(
        AccessAction::Deny,
        vec![
            AccessRule {
                matcher: HostRule::cidr("::ffff:192.0.2.0/120").unwrap(),
                action: AccessAction::Deny,
            },
            AccessRule {
                matcher: HostRule::cidr("192.0.2.0/24").unwrap(),
                action: AccessAction::Allow,
            },
        ],
    );
    assert_eq!(policy.decide(&target).reason, DecisionReason::AllowRule);
    assert!(policy.decide(&target).allowed);
}

#[test]
fn single_address_rules_match_exact_addresses() {
    let rules = HostRules::new(vec![
        HostRule::cidr("192.0.2.1").unwrap(),
        HostRule::cidr("2001:db8::1").unwrap(),
        HostRule::domain("api.example.com").unwrap(),
    ]);
    for host in [ip("192.0.2.1"), ip("2001:db8::1"), domain("api.example.com")] {
        assert!(rules.matches(&host));
    }
    for host in [
        ip("192.0.2.2"),
        ip("2001:db8::2"),
        ip("::ffff:192.0.2.1"),
        domain("other.example.com"),
    ] {
        assert!(!rules.matches(&host));
    }
}

#[test]
fn first_matching_rule_wins_and_default_is_applied() {
    let mut policy = AccessPolicy::new(
        AccessAction::Deny,
        vec![
            AccessRule {
                matcher: HostRule::domain("api.example.com").unwrap(),
                action: AccessAction::Allow,
            },
            AccessRule {
                matcher: HostRule::domain(".example.com").unwrap(),
                action: AccessAction::Deny,
            },
            AccessRule {
                matcher: HostRule::cidr("192.0.2.128/25").unwrap(),
                action: AccessAction::Deny,
            },
            AccessRule {
                matcher: HostRule::cidr("192.0.2.0/24").unwrap(),
                action: AccessAction::Allow,
            },
        ],
    );
    for (host, allowed, reason) in [
        (domain("api.example.com"), true, DecisionReason::AllowRule),
        (domain("other.example.com"), false, DecisionReason::DenyRule),
        (ip("192.0.2.128"), false, DecisionReason::DenyRule),
        (ip("192.0.2.127"), true, DecisionReason::AllowRule),
    ] {
        assert_eq!(policy.decide(&host), AccessDecision { allowed, reason });
    }
    policy.rules.reverse();
    assert_eq!(
        policy.decide(&domain("api.example.com")),
        AccessDecision {
            allowed: false,
            reason: DecisionReason::DenyRule
        }
    );
    assert_eq!(
        policy.decide(&ip("192.0.2.128")),
        AccessDecision {
            allowed: true,
            reason: DecisionReason::AllowRule
        }
    );
    let host = ip("::ffff:192.0.2.1");
    assert_eq!(
        policy.decide(&host),
        AccessDecision {
            allowed: false,
            reason: DecisionReason::Default
        }
    );
    policy.default = AccessAction::Allow;
    assert_eq!(
        policy.decide(&host),
        AccessDecision {
            allowed: true,
            reason: DecisionReason::Default
        }
    );
}
