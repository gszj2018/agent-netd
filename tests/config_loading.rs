use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use agent_netd::{
    config::load_config,
    destination::{DomainName, Host},
    error::{Error, FileRole},
};

use secrecy::ExposeSecret;
use support::config::{path_value, sample_config, sample_policy, yaml_text};
use yaml_serde::Value;

mod support;

#[cfg(unix)]
const EMPTY_CREDENTIALS: &str = "api_keys: {}\nupstream_auths: {}\n";

fn set_mode(_path: &Path, _mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(_path, fs::Permissions::from_mode(_mode)).unwrap();
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    main: PathBuf,
    policy: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let main = root.join("config.yaml");
        let policy = root.join("policy.yaml");
        fs::write(&policy, yaml_text(&sample_policy())).unwrap();
        set_mode(&policy, 0o600);
        Self {
            _temp: temp,
            root,
            main,
            policy,
        }
    }

    fn write(&self, relative: &str, content: &str, mode: u32) -> PathBuf {
        let path = self.root.join(relative);
        fs::write(&path, content).unwrap();
        set_mode(&path, mode);
        path
    }

    fn main(&self, config: &Value) {
        self.write("config.yaml", &yaml_text(config), 0o600);
    }

    fn config(&self) -> Value {
        sample_config(&self.policy)
    }

    fn policy(&self, policy: &Value) {
        self.write("policy.yaml", &yaml_text(policy), 0o600);
    }

    fn with_ca(&self, mut config: Value) -> Value {
        config["provider_auth"]["ca"]["cert_file"] = path_value(&self.root.join("certs/root.pem"));
        config["provider_auth"]["ca"]["key_file"] = path_value(&self.root.join("keys/root.key"));
        config
    }

    fn with_secrets(&self, mut config: Value, filename: &str) -> Value {
        config["secrets"]["file"] = path_value(&self.root.join(filename));
        config
    }
}

#[test]
fn read_only_configuration_and_absolute_paths() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config());
    let mut policy = sample_policy();
    policy["acl"]["rules"] = yaml_serde::from_str("[{ domain: '.Example.com', action: allow }]").unwrap();
    fixture.policy(&policy);
    let candidate = load_config(&fixture.main).unwrap();
    let config = candidate.into_config().unwrap();
    assert!(
        config
            .acl
            .decide(&Host::Domain(DomainName::parse("a.example.com").unwrap()))
            .allowed
    );
    assert_eq!(config.static_config.policy_file, fixture.policy);
    assert!(config.static_config.logging.access.enabled);
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn policy_path_follows_current_symlink_target() {
    let fixture = Fixture::new();
    let link = fixture.root.join("linked.yaml");
    symlink(&fixture.policy, &link).unwrap();
    let mut main = fixture.config();
    main["policy"]["file"] = path_value(&link);
    fixture.main(&main);
    let original = load_config(&fixture.main).unwrap();
    let config = original.config();
    assert_eq!(config.static_config.policy_file, link);
    assert!(!config.udp_enabled);

    let mut policy = sample_policy();
    policy["udp"]["enabled"] = true.into();
    let replacement = fixture.write("replacement.yaml", &yaml_text(&policy), 0o600);
    fs::remove_file(&link).unwrap();
    symlink(replacement, &link).unwrap();
    let candidate = load_config(&fixture.main).unwrap();
    assert!(candidate.config().udp_enabled);
    assert!(!config.udp_enabled);
}

#[test]
fn missing_configuration_path_is_an_error() {
    let fixture = Fixture::new();
    assert!(
        matches!(load_config(&fixture.main), Err(Error::File { role: FileRole::MainConfig, path, .. }) if path == fixture.main)
    );
    assert!(!fixture.main.exists());
}

#[test]
fn requires_explicit_logging_fields() {
    let fixture = Fixture::new();
    let config = fixture.config();
    for (section, field) in [
        ("access", "enabled"),
        ("error", "level"),
        ("error", "format"),
        ("error", "filter_source"),
    ] {
        let mut missing = config.clone();
        assert!(
            missing["logging"][section]
                .as_mapping_mut()
                .unwrap()
                .remove(field)
                .is_some()
        );
        fixture.main(&missing);
        assert!(matches!(load_config(&fixture.main), Err(Error::Yaml { .. })));
    }
}

#[test]
fn loads_access_log_switch() {
    let fixture = Fixture::new();
    for enabled in [true, false] {
        let mut config = fixture.config();
        config["logging"]["access"]["enabled"] = enabled.into();
        fixture.main(&config);
        let config = load_config(&fixture.main).unwrap().into_config().unwrap();
        assert_eq!(config.static_config.logging.access.enabled, enabled);
    }
    assert_eq!(fs::read_dir(&fixture.root).unwrap().count(), 2);
}

#[test]
fn rejects_relative_or_empty_path_fields() {
    let fixture = Fixture::new();
    for invalid in [Path::new("relative"), Path::new("")] {
        let invalid_value = path_value(invalid);
        let config = fixture.config();
        let mut policy = config.clone();
        policy["policy"]["file"] = invalid_value.clone();
        let mut secrets = config.clone();
        secrets["secrets"]["file"] = invalid_value.clone();
        let mut upstream_ca = config.clone();
        upstream_ca["provider_auth"]["upstream_ca_file"] = invalid_value.clone();
        let mut cert = fixture.with_ca(config.clone());
        cert["provider_auth"]["ca"]["cert_file"] = invalid_value.clone();
        let mut key = fixture.with_ca(config.clone());
        key["provider_auth"]["ca"]["key_file"] = invalid_value;
        for config in [policy, secrets, upstream_ca, cert, key] {
            fixture.main(&config);
            assert!(matches!(
                load_config(&fixture.main),
                Err(Error::Config("path must be absolute"))
            ));
        }
    }
}

#[cfg(windows)]
#[test]
fn rejects_windows_partially_qualified_paths() {
    let fixture = Fixture::new();
    for invalid in [r"C:policy.yaml", r"\policy.yaml"] {
        let mut config = fixture.config();
        config["policy"]["file"] = path_value(Path::new(invalid));
        fixture.main(&config);
        assert!(matches!(
            load_config(&fixture.main),
            Err(Error::Config("path must be absolute"))
        ));
    }
}

#[test]
fn loads_referenced_credentials() {
    let fixture = Fixture::new();
    let mut policy = sample_policy();
    policy["upstream"]["socks"] = "proxy.example.com:1080".into();
    policy["upstream"]["auth"] = "demo".into();
    fixture.policy(&policy);
    fixture.main(&fixture.config());
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Config("unknown upstream auth reference"))
    ));
    fixture.main(&fixture.with_secrets(fixture.config(), "credentials.yaml"));
    fixture.write(
        "credentials.yaml",
        "upstream_auths:\n  demo:\n    username: fictional-user\n    password: ''",
        0o600,
    );
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Config("invalid upstream auth"))
    ));
    let valid = "upstream_auths:\n  demo: {username: fictional-user, password: fictional-password}";
    fixture.write(
        "credentials.yaml",
        &format!("{valid}\n  unused: {{username: fictional-other, password: ''}}"),
        0o600,
    );
    assert!(matches!(load_config(&fixture.main), Err(Error::Config(_))));
    fixture.write("credentials.yaml", valid, 0o600);
    let candidate = load_config(&fixture.main).unwrap();
    assert_eq!(
        candidate.config().static_config.secrets_file.as_deref(),
        Some(fixture.root.join("credentials.yaml").as_path())
    );
    let auth = candidate.config().upstream.as_ref().unwrap().auth.as_ref().unwrap();
    assert_eq!(auth.username, "fictional-user");
    assert_eq!(auth.password.expose_secret(), "fictional-password");
}

#[cfg(unix)]
#[test]
fn rejects_invalid_unix_target_modes() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config());
    set_mode(&fixture.main, 0o666);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File {
            role: FileRole::MainConfig,
            message: "invalid Unix mode for",
            ..
        })
    ));
    fixture.main(&fixture.with_secrets(fixture.config(), "credentials.yaml"));
    set_mode(&fixture.policy, 0o666);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File {
            role: FileRole::Policy,
            message: "invalid Unix mode for",
            ..
        })
    ));
    set_mode(&fixture.policy, 0o600);
    let credentials = fixture.write("credentials.yaml", EMPTY_CREDENTIALS, 0o644);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File {
            role: FileRole::Credentials,
            message: "invalid Unix mode for",
            ..
        })
    ));
    set_mode(&credentials, 0o600);
    fixture.main(&fixture.with_ca(fixture.config()));
    fs::create_dir(fixture.root.join("certs")).unwrap();
    fs::create_dir(fixture.root.join("keys")).unwrap();
    fixture.write("certs/root.pem", "fictional certificate", 0o644);
    let key = fixture.write("keys/root.key", "fictional private key", 0o644);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File {
            role: FileRole::CaPrivateKey,
            message: "invalid Unix mode for",
            ..
        })
    ));
    set_mode(&key, 0o600);
    assert!(matches!(load_config(&fixture.main), Err(Error::Tls(_))));
}

#[test]
fn rejects_non_file_configuration() {
    let fixture = Fixture::new();
    assert!(load_config(&fixture.root).is_err());
    fixture.main(&fixture.with_secrets(fixture.config(), "credentials.yaml"));
    fs::create_dir(fixture.root.join("credentials.yaml")).unwrap();
    assert!(load_config(&fixture.main).is_err());
}

#[test]
fn ca_configuration_is_optional_with_required_paths() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config());
    let candidate = load_config(&fixture.main).unwrap();
    let config = candidate.config();
    assert!(config.static_config.provider_tls.ca.is_none());
    assert!(config.static_config.provider_tls.resources.is_none());
    drop(candidate);
    let cert = fixture.root.join("certs/root.pem");
    let key = fixture.root.join("keys/root.key");
    let mut cert_only = Value::Mapping(yaml_serde::Mapping::new());
    cert_only["cert_file"] = path_value(&cert);
    let mut key_only = Value::Mapping(yaml_serde::Mapping::new());
    key_only["key_file"] = path_value(&key);
    for ca in [Value::Mapping(yaml_serde::Mapping::new()), cert_only, key_only] {
        let mut config = fixture.config();
        config["provider_auth"]["ca"] = ca;
        fixture.main(&config);
        assert!(matches!(
            load_config(&fixture.main),
            Err(Error::Yaml {
                role: FileRole::MainConfig,
                ..
            })
        ));
    }
    fixture.main(&fixture.with_ca(fixture.config()));
    let candidate = load_config(&fixture.main).unwrap();
    let config = candidate.into_config().unwrap();
    let ca = config.static_config.provider_tls.ca.as_ref().unwrap();
    assert_eq!(ca.cert_file, cert);
    assert_eq!(ca.key_file, key);
    assert!(config.static_config.provider_tls.resources.is_none());
    assert!(!cert.parent().unwrap().exists());
    assert!(!key.parent().unwrap().exists());
}

#[test]
fn rejects_incomplete_ca() {
    let fixture = Fixture::new();
    fixture.main(&fixture.with_ca(fixture.config()));
    fs::create_dir(fixture.root.join("certs")).unwrap();
    let ca = fixture.write("certs/root.pem", "not-a-real-certificate", 0o644);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Config("incomplete CA certificate/key pair"))
    ));
    assert!(ca.exists());
    assert!(!fixture.root.join("keys/root.key").exists());
}

#[test]
fn readonly_inputs_can_share_a_file() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("certs")).unwrap();
    fs::create_dir(fixture.root.join("keys")).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let certificate = params.self_signed(&key).unwrap();
    let cert = fixture.write("certs/root.pem", &certificate.pem(), 0o600);
    fixture.write("keys/root.key", &key.serialize_pem(), 0o600);
    let mut config = fixture.with_ca(fixture.config());
    config["provider_auth"]["upstream_ca_file"] = path_value(&cert);
    fixture.main(&config);
    let prepared = load_config(&fixture.main).unwrap().into_config().unwrap();
    assert!(prepared.static_config.provider_tls.resources.is_some());

    // An explicit trust root must still be validated without a signing CA.
    config["provider_auth"].as_mapping_mut().unwrap().remove("ca");
    fixture.main(&config);
    let trust_only = load_config(&fixture.main).unwrap().into_config().unwrap();
    assert!(trust_only.static_config.provider_tls.resources.is_none());
    let upstream = fixture.root.join("upstream.pem");
    config["provider_auth"]["upstream_ca_file"] = path_value(&upstream);
    fixture.main(&config);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File { role: FileRole::UpstreamCa, path, .. }) if path == upstream
    ));
    fixture.write(
        "upstream.pem",
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        0o600,
    );
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Tls("invalid certificate PEM"))
    ));
}

#[test]
fn empty_main_path_and_non_utf8_inputs_are_rejected_before_parsing() {
    assert!(matches!(
        load_config(Path::new("")),
        Err(Error::Config("empty configuration path"))
    ));
    for role in [
        FileRole::MainConfig,
        FileRole::Policy,
        FileRole::Credentials,
        FileRole::CaCertificate,
        FileRole::CaPrivateKey,
    ] {
        let fixture = Fixture::new();
        let credentials = fixture.write("secrets.yaml", "{}", 0o600);
        let mut config = fixture.with_secrets(fixture.config(), "secrets.yaml");
        let cert = fixture.root.join("ca.crt");
        let key = fixture.root.join("ca.key");
        if matches!(role, FileRole::CaCertificate | FileRole::CaPrivateKey) {
            config["provider_auth"]["ca"]["cert_file"] = path_value(&cert);
            config["provider_auth"]["ca"]["key_file"] = path_value(&key);
            fixture.write("ca.crt", "fictional certificate", 0o600);
            fixture.write("ca.key", "fictional key", 0o600);
        }
        fixture.main(&config);
        let input = match role {
            FileRole::MainConfig => &fixture.main,
            FileRole::Policy => &fixture.policy,
            FileRole::Credentials => &credentials,
            FileRole::CaCertificate => &cert,
            FileRole::CaPrivateKey => &key,
            _ => unreachable!(),
        };
        fs::write(input, b"fictional-sensitive-content\xff\n").unwrap();
        let error = load_config(&fixture.main).unwrap_err();
        assert!(matches!(&error, Error::File { role: reported, path, .. } if *reported == role && path == input));
        assert!(!format!("{error} {error:?}").contains("fictional-sensitive-content"));
    }
}

#[test]
fn bounded_input_and_redacted_parse_failure() {
    let fixture = Fixture::new();
    fixture.main(&fixture.with_secrets(fixture.config(), "credentials.yaml"));
    fixture.write(
        "credentials.yaml",
        "upstream_auths: {}\napi_keys:\n  demo:\n    unknown: fictional-invalid-field\n    value: fictional-api-key",
        0o600,
    );
    let error = load_config(&fixture.main).unwrap_err();
    let output = format!("{error} {error:?}");
    assert!(!output.contains("fictional-invalid-field"));
    assert!(!output.contains("fictional-api-key"));
    assert!(matches!(
        error,
        Error::RedactedYaml {
            role: FileRole::Credentials,
            ..
        }
    ));
    fixture.write("credentials.yaml", &"#".repeat(1024 * 1024 + 1), 0o600);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Config("configuration or credential file exceeds size limit"))
    ));
    let mut invalid = fixture.config();
    invalid["logging"]["error"]["level"] = "invalid-log-level".into();
    fixture.main(&invalid);
    let error = load_config(&fixture.main).unwrap_err();
    assert!(error.to_string().contains("invalid-log-level"));
    assert!(matches!(
        error,
        Error::Yaml {
            role: FileRole::MainConfig,
            ..
        }
    ));
    fixture.write("config.yaml", &"#".repeat(1024 * 1024 + 1), 0o600);
    assert!(load_config(&fixture.main).is_err());
    fixture.main(&fixture.config());
    fixture.write("policy.yaml", "acl: [", 0o600);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Yaml {
            role: FileRole::Policy,
            ..
        })
    ));
    fixture.write("policy.yaml", &"#".repeat(1024 * 1024 + 1), 0o600);
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::Config("configuration or credential file exceeds size limit"))
    ));
}

#[test]
fn policy_must_be_an_existing_regular_file() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config());
    fs::remove_file(&fixture.policy).unwrap();
    assert!(
        matches!(load_config(&fixture.main), Err(Error::File { role: FileRole::Policy, path, .. }) if path == fixture.policy)
    );
    assert!(!fixture.policy.exists());
    fs::create_dir(&fixture.policy).unwrap();
    assert!(matches!(
        load_config(&fixture.main),
        Err(Error::File {
            role: FileRole::Policy,
            ..
        })
    ));
}

#[test]
fn missing_paths_are_not_created() {
    let fixture = Fixture::new();
    fixture.main(&fixture.with_secrets(fixture.config(), "missing.yaml"));
    assert!(load_config(&fixture.main).is_err());
    assert!(!fixture.root.join("missing.yaml").exists());
}
