use crate::{
    destination::Host,
    unit_test_kit::support::{config_root, sample_config, sample_policy},
};

use super::{
    runtime::{CaConfig, LogFormat},
    *,
};

const EMPTY_CREDENTIALS: &str = "api_keys: {}\nupstream_auths: {}\n";

fn compile_config(main: &str, policy: &str, secrets: &str) -> Result<Arc<RuntimeConfig>> {
    let raw: ConfigFile = parse(main, FileRole::MainConfig)?;
    raw.check_paths()?;
    let policy: PolicyFile = parse(policy, FileRole::Policy)?;
    let credentials = parse_credentials(secrets)?;
    credentials.validate()?;
    let static_config = build_static_config(raw, CaStatus::Absent)?;
    build_runtime_config(static_config, policy, credentials)
}

#[test]
fn sample_compiles_into_deny_policy() {
    let config = compile_config(
        &sample_config(),
        &sample_policy(),
        include_str!("../../../configs/secrets.yaml"),
    )
    .unwrap();
    let host = Host::Domain(DomainName::parse("api.example.com").unwrap());
    assert!(!config.acl.decide(&host).allowed);
    assert!(!config.udp_enabled);
    assert!(config.upstream.socks.is_none());
    assert!(!config.provider_auth.has_targets());
    assert_eq!(config.static_config.listen, "127.0.0.1:1080".parse().unwrap());
    let candidate = ConfigCandidate {
        config,
        inputs: Vec::new(),
    };
    assert!(candidate.check_ca_required().is_ok());
}

#[test]
fn strict_schema_and_bounds() {
    let main = sample_config();
    let policy = sample_policy();
    for (from, to) in [
        ("server:\n", "server:\n  unknown: 1\n"),
        ("max_connections: 256", "max_connections: 0"),
        ("max_udp_associations: 64", "max_udp_associations: 0"),
        (
            "max_http_streams_per_connection: 32",
            "max_http_streams_per_connection: 0",
        ),
        ("max_http_header_bytes: 65536", "max_http_header_bytes: 0"),
        ("listen: \"127.0.0.1:1080\"", "listen: '127.0.0.1:0'"),
    ] {
        assert!(
            compile_config(&main.replace(from, to), &policy, EMPTY_CREDENTIALS).is_err(),
            "{to}"
        );
    }
    for (from, to) in [
        ("default: \"deny\"", "default: 'maybe'"),
        (
            "  rules: []",
            "  rules:\n    - { domain: api.example.com, action: allow, unknown: true }",
        ),
        ("upstream:\n", "upstream:\n  socks: 'proxy.example.com'\n"),
        ("upstream:\n", "upstream:\n  socks: '127.0.0.1:0'\n"),
    ] {
        assert!(
            compile_config(&main, &policy.replace(from, to), EMPTY_CREDENTIALS).is_err(),
            "{to}"
        );
    }
    assert!(compile_config(&format!("{main}\nrpc:\n  enabled: true"), &policy, EMPTY_CREDENTIALS).is_err());
    assert!(
        compile_config(
            &main,
            &policy,
            "upstream_auths: {}\napi_keys:\n  demo:\n    value: fictional\n    unknown: 1"
        )
        .is_err()
    );
}

#[test]
fn ordered_acl_and_exclusion_rules_are_compiled() {
    let sample = sample_policy()
        .replace("  rules: []", "  rules:\n    - { domain: api.example.com, action: allow }\n    - { domain: .example.com, action: deny }\n    - { cidr: '192.0.2.1', action: deny }\n    - { cidr: '192.0.2.0/24', action: allow }\n    - { cidr: '2001:db8::1', action: allow }")
        .replace("  exclude: []", "  exclude:\n    - { domain: api.example.com }\n    - { cidr: '192.0.2.1' }\n    - { cidr: '2001:db8::1' }");
    let config = compile_config(&sample_config(), &sample, EMPTY_CREDENTIALS).unwrap();
    for (host, allowed, excluded) in [
        (Host::Domain(DomainName::parse("api.example.com").unwrap()), true, true),
        (
            Host::Domain(DomainName::parse("other.example.com").unwrap()),
            false,
            false,
        ),
        (Host::Ip("192.0.2.1".parse().unwrap()), false, true),
        (Host::Ip("192.0.2.2".parse().unwrap()), true, false),
        (Host::Ip("2001:db8::1".parse().unwrap()), true, true),
        (Host::Ip("2001:db8::2".parse().unwrap()), false, false),
    ] {
        assert_eq!(config.acl.decide(&host).allowed, allowed);
        assert_eq!(config.upstream.exclude.matches(&host), excluded);
    }
}

#[test]
fn rejects_malformed_rule_entries() {
    let main = sample_config();
    let sample = sample_policy();
    for rule in [
        "{ domain: api.example.com }",
        "{ action: allow }",
        "{ domain: api.example.com, cidr: '192.0.2.1', action: allow }",
        "{ domain: api.example.com, action: invalid }",
        "{ cidr: '192.0.2.1/33', action: allow }",
    ] {
        let text = sample.replace("  rules: []", &format!("  rules:\n    - {rule}"));
        assert!(compile_config(&main, &text, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
    for rule in [
        "{}",
        "{ domain: api.example.com, cidr: '192.0.2.1' }",
        "{ domain: api.example.com, action: allow }",
        "{ cidr: '2001:db8::1/129' }",
    ] {
        let text = sample.replace("  exclude: []", &format!("  exclude:\n    - {rule}"));
        assert!(compile_config(&main, &text, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
}

#[test]
fn upstream_socks_endpoint_is_optional() {
    let main = sample_config();
    let sample = sample_policy();
    let config = compile_config(&main, &sample, EMPTY_CREDENTIALS).unwrap();
    assert!(config.upstream.socks.is_none());
    for endpoint in ["127.0.0.1:1081", "[::1]:1081", "proxy.example.com:1081"] {
        let text = sample.replace("upstream:\n", &format!("upstream:\n  socks: '{endpoint}'\n"));
        let config = compile_config(&main, &text, EMPTY_CREDENTIALS).unwrap();
        assert_eq!(
            config.upstream.socks,
            Some(Destination::parse_endpoint(endpoint).unwrap())
        );
        assert!(config.upstream.auth.is_none());
    }
}

#[test]
fn logging_configuration_accepts_supported_levels_and_formats() {
    let sample = sample_config();
    for (level, expected) in [
        ("error", tracing::Level::ERROR),
        ("warn", tracing::Level::WARN),
        ("info", tracing::Level::INFO),
        ("debug", tracing::Level::DEBUG),
        ("trace", tracing::Level::TRACE),
    ] {
        for (format, expected_format) in [("text", LogFormat::Text), ("json", LogFormat::Json)] {
            let text = sample
                .replace("level: \"info\"", &format!("level: {level}"))
                .replace("format: \"text\"", &format!("format: {format}"));
            let config = compile_config(&text, &sample_policy(), EMPTY_CREDENTIALS).unwrap();
            assert_eq!(tracing::Level::from(config.static_config.logging.error.level), expected);
            assert_eq!(config.static_config.logging.error.format, expected_format);
        }
    }
}

#[test]
fn references_and_target_normalization() {
    let credentials = "api_keys:\n  demo:\n    value: fictional-api-key\nupstream_auths:\n  proxy:\n    username: fictional-user\n    password: fictional-password";
    let root = config_root();
    let ca = format!("  ca:\n    cert_file: '{root}/ca.crt'\n    key_file: '{root}/ca.key'");
    let target = "    'API.Example.COM.':\n      auth:\n        kind: bearer\n      mapping:\n        'fictional-placeholder': 'demo'";
    let main = sample_config();
    let with_ca = main.replace("provider_auth: {}", &format!("provider_auth:\n{ca}"));
    let sample = sample_policy();
    let configured = sample.replace("\n  targets: {}\n", &format!("\n  targets:\n{target}\n"));
    let config = compile_config(&with_ca, &configured, credentials).unwrap();
    let resolved = config
        .provider_auth
        .target(&DomainName::parse("api.example.com").unwrap())
        .unwrap();
    assert!(matches!(resolved.auth(), ProviderAuth::Bearer));
    assert_eq!(resolved.auth().header_name(), "authorization");
    assert_eq!(
        resolved
            .api_key("fictional-placeholder")
            .unwrap()
            .value()
            .expose_secret(),
        "fictional-api-key"
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("fictional-api-key"));
    let candidate = ConfigCandidate {
        config,
        inputs: Vec::new(),
    };
    assert!(matches!(
        candidate.check_ca_required(),
        Err(Error::Config(
            "provider credential injection requires an existing CA; run agent-netd ca --config PATH first"
        ))
    ));
    assert!(compile_config(&main, &configured, credentials).is_err());
    assert!(compile_config(&with_ca, &configured, EMPTY_CREDENTIALS).is_err());
    assert!(compile_config(&with_ca, &configured.replace("'demo'", "'proxy'"), credentials).is_err());
    let duplicate = configured.replace(
        target,
        &format!("{target}\n{}", target.replace("API.Example.COM.", "api.example.com")),
    );
    assert!(matches!(
        compile_config(&with_ca, &duplicate, credentials),
        Err(Error::Config("duplicate provider target domain"))
    ));
    assert!(
        compile_config(
            &with_ca,
            &configured.replace("API.Example.COM.", "*.example.com"),
            credentials
        )
        .is_err()
    );
    assert!(
        compile_config(
            &main,
            &sample.replace(
                "upstream:\n",
                "upstream:\n  socks: 'proxy.example.com:1081'\n  auth: 'demo'\n"
            ),
            credentials
        )
        .is_err()
    );
}

#[test]
fn provider_authentication_header_validation() {
    let credentials = parse_credentials("api_keys:\n  demo:\n    value: fictional-key\nupstream_auths: {}").unwrap();
    credentials.validate().unwrap();
    let keys: HashMap<_, _> = credentials
        .api_keys
        .into_iter()
        .map(|(name, key)| (name, Arc::new(key)))
        .collect();
    for header in [
        "Host",
        "Connection",
        "Transfer-Encoding",
        "Proxy-Authorization",
        "Content-Length",
        "TE",
        "X-Forwarded-Host",
        "bad name",
        ":authority",
    ] {
        let text = format!("auth:\n  kind: header\n  header: '{header}'\nmapping:\n  fictional-placeholder: demo");
        let target = parse::<schema::ProviderTarget>(&text, FileRole::Policy).unwrap();
        assert!(resolve_provider_target(target, &keys).is_err(), "{header}");
    }
    let target = parse::<schema::ProviderTarget>(
        "auth:\n  kind: header\n  header: X-API-Key\nmapping:\n  fictional-placeholder: demo",
        FileRole::Policy,
    )
    .unwrap();
    let target = resolve_provider_target(target, &keys).unwrap();
    assert_eq!(target.auth().header_name(), "x-api-key");
    assert_eq!(
        target.api_key("fictional-placeholder").unwrap().value().expose_secret(),
        "fictional-key"
    );
    assert!(!format!("{target:?}").contains("fictional-key"));
}

#[test]
fn provider_targets_share_api_keys() {
    let root = config_root();
    let main = sample_config().replace(
        "provider_auth: {}",
        &format!("provider_auth:\n  ca:\n    cert_file: '{root}/ca.crt'\n    key_file: '{root}/ca.key'"),
    );
    let configured = sample_policy().replace(
        "  targets: {}\n",
        "  targets:\n    api.example.com:\n      auth:\n        kind: bearer\n      mapping:\n        fictional-placeholder: demo\n        another-placeholder: demo\n        other-key-placeholder: other\n    api.example.net:\n      auth:\n        kind: header\n        header: X-API-Key\n      mapping:\n        fictional-placeholder: demo\n",
    );
    let config = compile_config(
        &main,
        &configured,
        "api_keys:\n  demo:\n    value: fictional-key\n  other:\n    value: fictional-other-key\nupstream_auths: {}",
    )
    .unwrap();
    let bearer = config
        .provider_auth
        .target(&DomainName::parse("api.example.com").unwrap())
        .unwrap();
    let header = config
        .provider_auth
        .target(&DomainName::parse("api.example.net").unwrap())
        .unwrap();
    assert!(matches!(bearer.auth(), ProviderAuth::Bearer));
    assert!(matches!(header.auth(), ProviderAuth::Header { .. }));
    let key = bearer.api_key("fictional-placeholder").unwrap();
    assert_eq!(key.value().expose_secret(), "fictional-key");
    assert!(std::ptr::eq(key, header.api_key("fictional-placeholder").unwrap()));
    assert!(std::ptr::eq(key, bearer.api_key("another-placeholder").unwrap()));
    assert_eq!(
        bearer.api_key("other-key-placeholder").unwrap().value().expose_secret(),
        "fictional-other-key"
    );
    for missing in ["fictional", "Fictional-placeholder", "unknown-placeholder"] {
        assert!(bearer.api_key(missing).is_none());
    }
    assert!(header.api_key("another-placeholder").is_none());
    assert!(
        config
            .provider_auth
            .target(&DomainName::parse("sub.api.example.com").unwrap())
            .is_none()
    );
    let debug = format!("{config:?}");
    for secret in ["fictional-key", "fictional-other-key"] {
        assert!(!debug.contains(secret));
    }
}

#[test]
fn provider_mapping_validates_each_placeholder_and_reference() {
    let credentials = parse_credentials("api_keys:\n  demo:\n    value: fictional-key\nupstream_auths: {}").unwrap();
    credentials.validate().unwrap();
    let keys: HashMap<_, _> = credentials
        .api_keys
        .into_iter()
        .map(|(name, key)| (name, Arc::new(key)))
        .collect();
    for placeholder in [
        String::new(),
        " leading".into(),
        "trailing ".into(),
        "line\nbreak".into(),
        "x".repeat(8193),
    ] {
        let target = schema::ProviderTarget {
            auth: schema::ProviderAuthMethod::Bearer {},
            mapping: HashMap::from([
                ("valid-placeholder".into(), "demo".into()),
                (placeholder, "demo".into()),
            ]),
        };
        assert!(matches!(
            resolve_provider_target(target, &keys),
            Err(Error::Config("invalid provider credential placeholder"))
        ));
    }
    let target = parse::<schema::ProviderTarget>(
        "auth:\n  kind: bearer\nmapping:\n  valid-placeholder: demo\n  invalid-placeholder: unknown",
        FileRole::Policy,
    )
    .unwrap();
    assert!(matches!(
        resolve_provider_target(target, &keys),
        Err(Error::Config("unknown API key reference"))
    ));
    let target = parse::<schema::ProviderTarget>("auth:\n  kind: bearer\nmapping: {}", FileRole::Policy).unwrap();
    let resolved = resolve_provider_target(target, &keys).unwrap();
    assert!(resolved.api_key("any-placeholder").is_none());
}

#[test]
fn ca_creation_rechecks_outputs_after_candidate_preparation() {
    let temp = tempfile::tempdir().unwrap();
    let mut candidate = ConfigCandidate {
        config: compile_config(&sample_config(), &sample_policy(), EMPTY_CREDENTIALS).unwrap(),
        inputs: Vec::new(),
    };
    let config = Arc::get_mut(&mut candidate.config).unwrap();
    let provider_tls = &mut Arc::get_mut(&mut config.static_config).unwrap().provider_tls;
    let cert = temp.path().join("certs/root.pem");
    let key = temp.path().join("keys/root.key");
    provider_tls.ca = Some(CaConfig {
        cert_file: cert.clone(),
        key_file: key.clone(),
    });
    assert!(candidate.check_ca_creation().is_ok());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    for path in [cert, key] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "fictional existing CA material").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            candidate.check_ca_creation(),
            Err(Error::Config("CA output already exists; refusing to overwrite"))
        ));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "fictional existing CA material"
        );
        std::fs::remove_file(&path).unwrap();
    }
}
