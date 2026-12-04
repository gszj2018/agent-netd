use super::*;

const EMPTY_CREDENTIALS: &str = "api_keys: {}\nupstream_auths: {}\n";

fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

fn sample_config() -> String {
    include_str!("../../../configs/config.yaml").replace("/var/log/agent-netd", config_root())
}

fn compile_config(main: &str, secrets: &str) -> Result<Arc<RuntimeConfig>> {
    let raw: ConfigFile = parse(main, FileRole::MainConfig)?;
    raw.check_paths()?;
    let credentials: Credentials = parse(secrets, FileRole::Credentials)?;
    credentials.validate()?;
    let path = Path::new(config_root()).join("config.yaml");
    build_runtime_config(raw, credentials, path, CaStatus::Absent)
}

#[test]
fn sample_compiles_into_deny_policy() {
    let config = compile_config(&sample_config(), include_str!("../../../configs/secrets.yaml")).unwrap();
    let host = Host::Domain(DomainName::parse("api.example.com").unwrap());
    assert!(!config.acl.decide(&host).allowed);
    assert!(!config.udp_enabled);
    assert!(config.upstream.socks.is_none());
    assert!(config.provider_auth.targets.is_empty());
    assert_eq!(config.listen, "127.0.0.1:1080".parse().unwrap());
    assert!(config.check_stage_support().is_ok());
}

#[test]
fn requires_all_non_optional_config_fields() {
    let sample = sample_config();
    // Removing any active field must invalidate the configuration, including
    // empty arrays, empty maps, and explicitly disabled feature flags.
    for (index, line) in sample.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.ends_with(':') || !trimmed.contains(':') {
            continue;
        }
        let missing = sample
            .lines()
            .enumerate()
            .filter_map(|(i, line)| (index != i).then_some(line))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            matches!(
                parse::<ConfigFile>(&missing, FileRole::MainConfig),
                Err(Error::Yaml { .. })
            ),
            "missing {line}"
        );
    }
    assert!(parse::<ConfigFile>("", FileRole::MainConfig).is_err());
}

#[test]
fn rejects_invalid_yaml_documents() {
    let sample = sample_config();
    for invalid in [
        "server: [".to_owned(),
        format!("{sample}\n---\n{sample}"),
        sample.replace("server:\n", "server:\n  listen: '127.0.0.1:1081'\n"),
    ] {
        assert!(matches!(
            parse::<ConfigFile>(&invalid, FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
}

#[test]
fn strict_schema_and_bounds() {
    let sample = sample_config();
    for (from, to) in [
        ("server:\n", "server:\n  unknown: 1\n"),
        ("default: \"deny\"", "default: 'maybe'"),
        (
            "  rules: []",
            "  rules:\n    - { domain: api.example.com, action: allow, unknown: true }",
        ),
        ("max_connections: 256", "max_connections: 0"),
        ("idle_timeout_ms: 300000", "idle_timeout_ms: 86400001"),
        ("listen: \"127.0.0.1:1080\"", "listen: '127.0.0.1:0'"),
        ("upstream:\n", "upstream:\n  socks: 'proxy.example.com'\n"),
        ("upstream:\n", "upstream:\n  socks: '127.0.0.1:0'\n"),
        ("upstream:\n", "upstream:\n  socks: '127.0.0.1:1080'\n"),
    ] {
        assert!(
            compile_config(&sample.replace(from, to), EMPTY_CREDENTIALS).is_err(),
            "{to}"
        );
    }
    assert!(compile_config(&format!("{sample}\nrpc:\n  enabled: true"), EMPTY_CREDENTIALS).is_err());
    assert!(
        compile_config(
            &sample,
            "upstream_auths: {}\napi_keys:\n  demo:\n    value: fictional\n    unknown: 1"
        )
        .is_err()
    );
}

#[test]
fn ordered_acl_and_exclusion_rules_are_compiled() {
    let sample = sample_config()
        .replace("  rules: []", "  rules:\n    - { domain: api.example.com, action: allow }\n    - { domain: .example.com, action: deny }\n    - { cidr: '192.0.2.1', action: deny }\n    - { cidr: '192.0.2.0/24', action: allow }\n    - { cidr: '2001:db8::1', action: allow }")
        .replace("  exclude: []", "  exclude:\n    - { domain: api.example.com }\n    - { cidr: '192.0.2.1' }\n    - { cidr: '2001:db8::1' }");
    let config = compile_config(&sample, EMPTY_CREDENTIALS).unwrap();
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
    let sample = sample_config();
    for rule in [
        "{ domain: api.example.com }",
        "{ action: allow }",
        "{ domain: api.example.com, cidr: '192.0.2.1', action: allow }",
        "{ domain: api.example.com, action: invalid }",
        "{ cidr: '192.0.2.1/33', action: allow }",
    ] {
        let text = sample.replace("  rules: []", &format!("  rules:\n    - {rule}"));
        assert!(compile_config(&text, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
    for rule in [
        "{}",
        "{ domain: api.example.com, cidr: '192.0.2.1' }",
        "{ domain: api.example.com, action: allow }",
        "{ cidr: '2001:db8::1/129' }",
    ] {
        let text = sample.replace("  exclude: []", &format!("  exclude:\n    - {rule}"));
        assert!(compile_config(&text, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
}

#[test]
fn upstream_socks_endpoint_is_optional() {
    let sample = sample_config();
    let config = compile_config(&sample, EMPTY_CREDENTIALS).unwrap();
    assert!(config.upstream.socks.is_none());
    for endpoint in ["127.0.0.1:1081", "[::1]:1081", "proxy.example.com:1081"] {
        let text = sample.replace("upstream:\n", &format!("upstream:\n  socks: '{endpoint}'\n"));
        let config = compile_config(&text, EMPTY_CREDENTIALS).unwrap();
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
            let config = compile_config(&text, EMPTY_CREDENTIALS).unwrap();
            assert_eq!(tracing::Level::from(config.logging.error.level), expected);
            assert_eq!(config.logging.error.format, expected_format);
        }
    }
    for (from, to) in [
        ("level: \"info\"", "level: invalid"),
        ("format: \"text\"", "format: invalid"),
    ] {
        assert!(matches!(
            parse::<ConfigFile>(&sample.replace(from, to), FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
}

#[test]
fn references_and_target_normalization() {
    let credentials = "api_keys:\n  demo:\n    value: fictional-api-key\nupstream_auths:\n  proxy:\n    username: fictional-user\n    password: fictional-password";
    let root = config_root();
    let ca = format!("  ca_cert_file: '{root}/ca.crt'\n  ca_key_file: '{root}/ca.key'");
    let target = "    'API.Example.COM.':\n      auth:\n        kind: bearer\n      mapping:\n        'fictional-placeholder': 'demo'";
    let sample = sample_config();
    let configured = sample.replace("\n  targets: {}\n", &format!("\n{ca}\n  targets:\n{target}\n"));
    let config = compile_config(&configured, credentials).unwrap();
    let resolved = &config.provider_auth.targets[&DomainName::parse("api.example.com").unwrap()];
    assert!(matches!(resolved.auth, ProviderAuth::Bearer));
    assert_eq!(resolved.auth.header_name(), "authorization");
    assert_eq!(
        resolved.mapping["fictional-placeholder"].value().expose_secret(),
        "fictional-api-key"
    );
    let debug = format!("{config:?}");
    assert!(!debug.contains("fictional-api-key"));
    assert!(matches!(
        config.check_ca_required(),
        Err(Error::Config(
            "provider credential injection requires an existing CA; run agent-netd ca --config PATH first"
        ))
    ));
    assert!(matches!(
        config.check_stage_support(),
        Err(Error::Config(
            "provider credential injection requires an existing CA; run agent-netd ca --config PATH first"
        ))
    ));
    assert!(
        compile_config(
            &sample.replace("\n  targets: {}\n", &format!("\n  targets:\n{target}\n")),
            credentials
        )
        .is_err()
    );
    assert!(compile_config(&configured, EMPTY_CREDENTIALS).is_err());
    assert!(compile_config(&configured.replace("'demo'", "'proxy'"), credentials).is_err());
    let duplicate = configured.replace(
        target,
        &format!("{target}\n{}", target.replace("API.Example.COM.", "api.example.com")),
    );
    assert!(matches!(
        compile_config(&duplicate, credentials),
        Err(Error::Config("duplicate provider target domain"))
    ));
    assert!(compile_config(&configured.replace("API.Example.COM.", "*.example.com"), credentials).is_err());
    assert!(
        compile_config(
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
    let credentials: Credentials = parse(
        "api_keys:\n  demo:\n    value: fictional-key\nupstream_auths: {}",
        FileRole::Credentials,
    )
    .unwrap();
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
        let target = parse::<schema::ProviderTarget>(&text, FileRole::MainConfig).unwrap();
        assert!(ProviderTarget::resolve(target, &keys).is_err(), "{header}");
    }
    let target = parse::<schema::ProviderTarget>(
        "auth:\n  kind: header\n  header: X-API-Key\nmapping:\n  fictional-placeholder: demo",
        FileRole::MainConfig,
    )
    .unwrap();
    let target = ProviderTarget::resolve(target, &keys).unwrap();
    assert_eq!(target.auth.header_name(), "x-api-key");
    assert_eq!(
        target.mapping["fictional-placeholder"].value().expose_secret(),
        "fictional-key"
    );
    assert!(!format!("{target:?}").contains("fictional-key"));
    for invalid in [
        "mapping: {}",
        "auth:\n  kind: bearer",
        "auth: {}\nmapping: {}",
        "auth:\n  kind: header\nmapping: {}",
        "auth:\n  kind: header\n  header: X-API-Key",
        "auth:\n  kind: invalid\nmapping: {}",
        "auth:\n  kind: bearer\n  header: X-API-Key\nmapping: {}",
        "auth:\n  kind: bearer\nmapping: []",
    ] {
        assert!(matches!(
            parse::<schema::ProviderTarget>(invalid, FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
}

#[test]
fn provider_targets_share_api_keys() {
    let root = config_root();
    let sample = sample_config();
    let configured = sample.replace(
        "  targets: {}\n",
        &format!("  ca_cert_file: '{root}/ca.crt'\n  ca_key_file: '{root}/ca.key'\n  targets:\n    api.example.com:\n      auth:\n        kind: bearer\n      mapping:\n        fictional-placeholder: demo\n        another-placeholder: demo\n        other-key-placeholder: other\n    api.example.net:\n      auth:\n        kind: header\n        header: X-API-Key\n      mapping:\n        fictional-placeholder: demo\n"),
    );
    let config = compile_config(
        &configured,
        "api_keys:\n  demo:\n    value: fictional-key\n  other:\n    value: fictional-other-key\nupstream_auths: {}",
    )
    .unwrap();
    let bearer = &config.provider_auth.targets[&DomainName::parse("api.example.com").unwrap()];
    let header = &config.provider_auth.targets[&DomainName::parse("api.example.net").unwrap()];
    assert!(matches!(bearer.auth, ProviderAuth::Bearer));
    assert!(matches!(header.auth, ProviderAuth::Header { .. }));
    let key = &bearer.mapping["fictional-placeholder"];
    assert_eq!(key.value().expose_secret(), "fictional-key");
    assert!(Arc::ptr_eq(key, &header.mapping["fictional-placeholder"]));
    assert!(Arc::ptr_eq(key, &bearer.mapping["another-placeholder"]));
    assert_eq!(
        bearer.mapping["other-key-placeholder"].value().expose_secret(),
        "fictional-other-key"
    );
    for missing in ["fictional", "Fictional-placeholder", "unknown-placeholder"] {
        assert!(!bearer.mapping.contains_key(missing));
    }
    assert!(!header.mapping.contains_key("another-placeholder"));
    let debug = format!("{config:?}");
    for secret in ["fictional-key", "fictional-other-key"] {
        assert!(!debug.contains(secret));
    }
}

#[test]
fn provider_mapping_validates_each_placeholder_and_reference() {
    let credentials: Credentials = parse(
        "api_keys:\n  demo:\n    value: fictional-key\nupstream_auths: {}",
        FileRole::Credentials,
    )
    .unwrap();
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
            ProviderTarget::resolve(target, &keys),
            Err(Error::Config("invalid provider credential placeholder"))
        ));
    }
    let target = parse::<schema::ProviderTarget>(
        "auth:\n  kind: bearer\nmapping:\n  valid-placeholder: demo\n  invalid-placeholder: unknown",
        FileRole::MainConfig,
    )
    .unwrap();
    assert!(matches!(
        ProviderTarget::resolve(target, &keys),
        Err(Error::Config("unknown API key reference"))
    ));
    let target = parse::<schema::ProviderTarget>("auth:\n  kind: bearer\nmapping: {}", FileRole::MainConfig).unwrap();
    let resolved = ProviderTarget::resolve(target, &keys).unwrap();
    assert!(!resolved.mapping.contains_key("any-placeholder"));
}

#[test]
fn manual_ca_creation_requires_unused_outputs() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = compile_config(&sample_config(), EMPTY_CREDENTIALS).unwrap();
    assert!(matches!(
        config.check_ca_creation(),
        Err(Error::Config(
            "ca requires provider_auth.ca_cert_file and provider_auth.ca_key_file"
        ))
    ));
    let provider_auth = &mut Arc::get_mut(&mut config).unwrap().provider_auth;
    let cert = temp.path().join("certs/root.pem");
    let key = temp.path().join("keys/root.key");
    provider_auth.ca_cert_file = Some(cert.clone());
    provider_auth.ca_key_file = Some(key.clone());
    assert!(config.check_ca_creation().is_ok());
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
            config.check_ca_creation(),
            Err(Error::Config("CA output already exists; refusing to overwrite"))
        ));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "fictional existing CA material"
        );
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn parse_errors_do_not_leak_source() {
    let error = parse::<Credentials>(
        "upstream_auths: {}\napi_keys:\n  test:\n    unknown: 'fictional-secret'\n    value: 'fictional-key'",
        FileRole::Credentials,
    )
    .err()
    .unwrap();
    let output = format!("{error} {error:?}");
    assert!(!output.contains("fictional-secret"));
    assert!(!output.contains("fictional-key"));
    assert!(matches!(
        error,
        Error::Yaml {
            role: FileRole::Credentials,
            ..
        }
    ));
    assert!(output.contains("invalid YAML in credentials"));
}
