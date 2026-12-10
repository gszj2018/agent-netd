use secrecy::ExposeSecret;
use yaml_serde::Value;

use crate::{
    destination::Host,
    unit_test_kit::support::{config_root, sample_config, sample_policy},
};

use super::{
    runtime::{CaConfig, LogFormat},
    *,
};

const EMPTY_CREDENTIALS: &str = "api_keys: {}\nupstream_auths: {}\n";

fn compile_config(main: &Value, policy: &Value, secrets: &str) -> Result<Arc<RuntimeConfig>> {
    let raw: ConfigFile = parse(&yaml_serde::to_string(main).unwrap(), FileRole::MainConfig)?;
    raw.check_paths()?;
    let policy: PolicyFile = parse(&yaml_serde::to_string(policy).unwrap(), FileRole::Policy)?;
    let credentials = parse_credentials(secrets)?;
    credentials.validate()?;
    let static_config = build_static_config(raw, None, None)?;
    build_runtime_config(static_config, policy, credentials, 1)
}

#[test]
fn empty_config_sections_use_acl_default() {
    let host = Host::Domain(DomainName::parse("api.example.com").unwrap());
    for explicit in [false, true] {
        let mut main = sample_config();
        let mut policy = sample_policy();
        if explicit {
            main["provider_auth"] = yaml_serde::from_str("{}").unwrap();
            policy["acl"]["rules"] = yaml_serde::from_str("[]").unwrap();
            policy["upstream"] = yaml_serde::from_str("exclude: []").unwrap();
            policy["provider_auth"]["targets"] = yaml_serde::from_str("{}").unwrap();
        }
        let credentials = include_str!("../../../configs/secrets.yaml");
        for (default, allowed) in [("deny", false), ("allow", true)] {
            policy["acl"]["default"] = default.into();
            let config = compile_config(&main, &policy, credentials).unwrap();
            assert_eq!(config.acl.decide(&host).allowed, allowed);
            assert!(!config.udp_enabled);
            assert!(config.upstream.socks.is_none());
            assert!(config.upstream.auth.is_none());
            assert!(!config.upstream.exclude.matches(&host));
            assert!(!config.provider_auth.has_targets());
            assert!(config.static_config.provider_tls.ca.is_none());
            assert!(config.static_config.provider_tls.upstream_ca_file.is_none());
            assert_eq!(config.static_config.listen, "127.0.0.1:1080".parse().unwrap());
            let candidate = ConfigCandidate { config };
            assert!(candidate.check_ca_required().is_ok());
        }
    }
}

#[test]
fn strict_schema_and_bounds() {
    let main = sample_config();
    let policy = sample_policy();
    for (section, field, value) in [
        ("server", "unknown", 1.into()),
        ("limits", "max_connections", 0.into()),
        ("limits", "max_udp_associations", 0.into()),
        ("limits", "max_http_streams_per_connection", 0.into()),
        ("limits", "max_http_header_bytes", 0.into()),
        ("server", "listen", "127.0.0.1:0".into()),
    ] {
        let mut invalid = main.clone();
        invalid[section][field] = value;
        assert!(
            compile_config(&invalid, &policy, EMPTY_CREDENTIALS).is_err(),
            "{section}.{field}"
        );
    }
    for (section, field, value) in [
        ("acl", "default", "maybe".into()),
        (
            "acl",
            "rules",
            yaml_serde::from_str("[{ domain: api.example.com, action: allow, unknown: true }]").unwrap(),
        ),
        ("upstream", "socks", "proxy.example.com".into()),
        ("upstream", "socks", "127.0.0.1:0".into()),
    ] {
        let mut invalid = policy.clone();
        invalid[section][field] = value;
        assert!(
            compile_config(&main, &invalid, EMPTY_CREDENTIALS).is_err(),
            "{section}.{field}"
        );
    }
    let mut invalid = main.clone();
    invalid["rpc"]["enabled"] = true.into();
    assert!(compile_config(&invalid, &policy, EMPTY_CREDENTIALS).is_err());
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
fn optimization_configuration_validates_and_preserves_values() {
    for enabled in [true, false] {
        let mut main = sample_config();
        main["optimize"]["io"]["enabled"] = enabled.into();
        for buffer_size in [1u32, 65536, 131072, i32::MAX as u32] {
            main["optimize"]["io"]["buffer_size"] = buffer_size.into();
            let config = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS).unwrap();
            assert_eq!(config.static_config.optimize.io.enabled, enabled);
            assert_eq!(config.static_config.optimize.io.buffer_size, Some(buffer_size));
        }
        for buffer_size in [0u32, i32::MAX as u32 + 1] {
            main["optimize"]["io"]["buffer_size"] = buffer_size.into();
            let result = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS);
            if enabled && cfg!(any(target_os = "linux", windows)) {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap().static_config.optimize.io.buffer_size, Some(buffer_size));
            }
        }
        main["optimize"]["io"]["buffer_size"] = 131072.into();
        #[cfg(windows)]
        let max_queue_size = windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE;
        #[cfg(not(windows))]
        let max_queue_size = u32::MAX;
        for queue_size in [1, 4096, 10_000, max_queue_size] {
            main["optimize"]["io"]["queue_size"] = queue_size.into();
            let config = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS).unwrap();
            assert_eq!(config.static_config.optimize.io.queue_size, Some(queue_size));
        }
        main["optimize"]["io"]["queue_size"] = 0.into();
        let result = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS);
        if enabled && cfg!(windows) {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().static_config.optimize.io.queue_size, Some(0));
        }
        #[cfg(windows)]
        {
            main["optimize"]["io"]["queue_size"] = (max_queue_size + 1).into();
            let result = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS);
            if enabled {
                assert!(result.is_err());
            } else {
                assert_eq!(
                    result.unwrap().static_config.optimize.io.queue_size,
                    Some(max_queue_size + 1)
                );
            }
        }
    }
}

#[test]
fn optimization_capacity_requirements_follow_platform_and_enabled_state() {
    for enabled in [false, true] {
        for buffer_size in [None, Some(131072u32)] {
            for queue_size in [None, Some(4096u32)] {
                for absent_as_null in [false, true] {
                    let mut main = sample_config();
                    main["optimize"]["io"]["enabled"] = enabled.into();
                    let io = main["optimize"]["io"].as_mapping_mut().unwrap();
                    for (field, size) in [("buffer_size", buffer_size), ("queue_size", queue_size)] {
                        match size {
                            Some(size) => {
                                io.insert(field.into(), size.into());
                            }
                            None if absent_as_null => {
                                io.insert(field.into(), yaml_serde::Value::Null);
                            }
                            None => {
                                io.remove(field);
                            }
                        }
                    }
                    let valid = !enabled
                        || ((!cfg!(any(target_os = "linux", windows)) || buffer_size.is_some())
                            && (!cfg!(windows) || queue_size.is_some()));
                    let result = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS);
                    if valid {
                        let config = result.unwrap();
                        assert_eq!(config.static_config.optimize.io.enabled, enabled);
                        assert_eq!(config.static_config.optimize.io.buffer_size, buffer_size);
                        assert_eq!(config.static_config.optimize.io.queue_size, queue_size);
                    } else {
                        assert!(result.is_err());
                    }
                }
            }
        }
    }
}

#[test]
fn ordered_acl_and_exclusion_rules_are_compiled() {
    let mut sample = sample_policy();
    sample["acl"]["rules"] = yaml_serde::from_str("- { domain: api.example.com, action: allow }\n- { domain: .example.com, action: deny }\n- { cidr: '192.0.2.1', action: deny }\n- { cidr: '192.0.2.0/24', action: allow }\n- { cidr: '2001:db8::1', action: allow }").unwrap();
    sample["upstream"]["exclude"] =
        yaml_serde::from_str("- { domain: api.example.com }\n- { cidr: '192.0.2.1' }\n- { cidr: '2001:db8::1' }")
            .unwrap();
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
        let mut invalid = sample.clone();
        invalid["acl"]["rules"] = Value::Sequence(vec![yaml_serde::from_str(rule).unwrap()]);
        assert!(compile_config(&main, &invalid, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
    for rule in [
        "{}",
        "{ domain: api.example.com, cidr: '192.0.2.1' }",
        "{ domain: api.example.com, action: allow }",
        "{ cidr: '2001:db8::1/129' }",
    ] {
        let mut invalid = sample.clone();
        invalid["upstream"]["exclude"] = Value::Sequence(vec![yaml_serde::from_str(rule).unwrap()]);
        assert!(compile_config(&main, &invalid, EMPTY_CREDENTIALS).is_err(), "{rule}");
    }
}

#[test]
fn upstream_socks_endpoint_is_optional() {
    let main = sample_config();
    let sample = sample_policy();
    let config = compile_config(&main, &sample, EMPTY_CREDENTIALS).unwrap();
    assert!(config.upstream.socks.is_none());
    for endpoint in ["127.0.0.1:1081", "[::1]:1081", "proxy.example.com:1081"] {
        let mut policy = sample.clone();
        policy["upstream"]["socks"] = endpoint.into();
        let config = compile_config(&main, &policy, EMPTY_CREDENTIALS).unwrap();
        assert_eq!(
            config.upstream.socks,
            Some(Destination::parse_endpoint(endpoint).unwrap())
        );
        assert!(config.upstream.auth.is_none());
        assert!(!config.upstream.exclude.matches(&Host::Ip("127.0.0.1".parse().unwrap())));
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
            for filter_source in [true, false] {
                let mut main = sample.clone();
                main["logging"]["error"]["level"] = level.into();
                main["logging"]["error"]["format"] = format.into();
                main["logging"]["error"]["filter_source"] = filter_source.into();
                let config = compile_config(&main, &sample_policy(), EMPTY_CREDENTIALS).unwrap();
                let error = &config.static_config.logging.error;
                assert_eq!(tracing::Level::from(error.level), expected);
                assert_eq!(error.format, expected_format);
                assert_eq!(error.filter_source, filter_source);
            }
        }
    }
}

#[test]
fn references_and_target_normalization() {
    let credentials = "api_keys:\n  demo:\n    value: fictional-api-key\nupstream_auths:\n  proxy:\n    username: fictional-user\n    password: fictional-password";
    let root = config_root();
    let main = sample_config();
    let mut with_ca = main.clone();
    with_ca["provider_auth"]["ca"]["cert_file"] = format!("{root}/ca.crt").into();
    with_ca["provider_auth"]["ca"]["key_file"] = format!("{root}/ca.key").into();
    let sample = sample_policy();
    let mut configured = sample.clone();
    configured["provider_auth"]["targets"]["API.Example.COM."] =
        yaml_serde::from_str("auth: { kind: bearer }\nmapping: { fictional-placeholder: demo }").unwrap();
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
    let candidate = ConfigCandidate { config };
    assert!(matches!(
        candidate.check_ca_required(),
        Err(Error::Config(
            "provider credential injection requires an existing CA; run agent-netd ca --config PATH first"
        ))
    ));
    assert!(compile_config(&main, &configured, credentials).is_err());
    assert!(compile_config(&with_ca, &configured, EMPTY_CREDENTIALS).is_err());
    let mut wrong_reference = configured.clone();
    wrong_reference["provider_auth"]["targets"]["API.Example.COM."]["mapping"]["fictional-placeholder"] =
        "proxy".into();
    assert!(compile_config(&with_ca, &wrong_reference, credentials).is_err());
    let mut duplicate = configured.clone();
    duplicate["provider_auth"]["targets"]["api.example.com"] =
        configured["provider_auth"]["targets"]["API.Example.COM."].clone();
    assert!(matches!(
        compile_config(&with_ca, &duplicate, credentials),
        Err(Error::Config("duplicate provider target domain"))
    ));
    let mut wildcard = configured.clone();
    let targets = wildcard["provider_auth"]["targets"].as_mapping_mut().unwrap();
    let target = targets.remove("API.Example.COM.").unwrap();
    targets.insert("*.example.com".into(), target);
    assert!(compile_config(&with_ca, &wildcard, credentials).is_err());
    let mut wrong_upstream = sample;
    wrong_upstream["upstream"]["socks"] = "proxy.example.com:1081".into();
    wrong_upstream["upstream"]["auth"] = "demo".into();
    assert!(compile_config(&main, &wrong_upstream, credentials).is_err());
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
        let mut target: Value =
            yaml_serde::from_str("auth: { kind: header }\nmapping: { fictional-placeholder: demo }").unwrap();
        target["auth"]["header"] = header.into();
        let target =
            parse::<schema::ProviderTarget>(&yaml_serde::to_string(&target).unwrap(), FileRole::Policy).unwrap();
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
    let mut main = sample_config();
    main["provider_auth"]["ca"]["cert_file"] = format!("{root}/ca.crt").into();
    main["provider_auth"]["ca"]["key_file"] = format!("{root}/ca.key").into();
    let mut configured = sample_policy();
    configured["provider_auth"]["targets"] = yaml_serde::from_str("api.example.com:\n  auth: { kind: bearer }\n  mapping: { fictional-placeholder: demo, another-placeholder: demo, other-key-placeholder: other }\napi.example.net:\n  auth: { kind: header, header: X-API-Key }\n  mapping: { fictional-placeholder: demo }").unwrap();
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
