use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use agent_netd::{
    config::{load_config, runtime::CaStatus},
    destination::{DomainName, Host},
    error::{Error, FileRole},
};

use support::config::{path_value, sample_config, sample_policy, yaml_text};
use yaml_serde::Value;

mod support;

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
        fs::write(&policy, include_str!("../configs/policy.yaml")).unwrap();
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

    fn config_for_log(&self, requests: &Path) -> Value {
        sample_config(&self.policy, requests)
    }

    fn config_with_log(&self, requests: &str) -> Value {
        self.config_for_log(&self.root.join(requests))
    }

    fn config(&self) -> Value {
        self.config_with_log("logs/requests.jsonl")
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
    fixture.main(&fixture.config_with_log("audit/requests.jsonl"));
    let mut policy = sample_policy();
    policy["acl"]["rules"] = yaml_serde::from_str("[{ domain: '.Example.com', action: allow }]").unwrap();
    fixture.policy(&policy);
    let candidate = load_config(&fixture.main).unwrap();
    candidate.check_existing_log().unwrap();
    let config = candidate.config();
    assert!(
        config
            .acl
            .decide(&Host::Domain(DomainName::parse("a.example.com").unwrap()))
            .allowed
    );
    assert_eq!(config.static_config.policy_file, fixture.policy);
    assert_eq!(
        config.static_config.logging.request.file,
        fixture.root.join("audit/requests.jsonl")
    );
    assert!(!fixture.root.join("audit").exists());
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

#[cfg(unix)]
#[test]
fn request_log_path_preserves_filesystem_resolution() {
    use std::io::Write;

    let fixture = Fixture::new();
    fs::create_dir_all(fixture.root.join("logs/nested")).unwrap();
    symlink(fixture.root.join("logs/nested"), fixture.root.join("alias")).unwrap();
    let path = fixture.root.join("alias/../requests.jsonl");
    let actual = fixture.write("logs/requests.jsonl", "existing record\n", 0o600);
    fixture.main(&fixture.config_for_log(&path));
    let candidate = load_config(&fixture.main).unwrap();
    assert_eq!(
        candidate.config().static_config.logging.request.file.as_os_str(),
        path.as_os_str()
    );
    let (_, mut log) = candidate.open_request_log().unwrap();
    log.write_all(b"new record\n").unwrap();
    log.flush().unwrap();
    assert_eq!(fs::read_to_string(actual).unwrap(), "existing record\nnew record\n");
    assert!(!fixture.root.join("requests.jsonl").exists());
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
    for (section, field) in [("request", "file"), ("error", "level"), ("error", "format")] {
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
fn rejects_relative_or_empty_path_fields() {
    let fixture = Fixture::new();
    let requests = fixture.root.join("requests.jsonl");
    for invalid in [Path::new("relative"), Path::new("")] {
        let invalid_value = path_value(invalid);
        let config = fixture.config_for_log(&requests);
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
        for config in [fixture.config_for_log(invalid), policy, secrets, upstream_ca, cert, key] {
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
    for invalid in [r"C:requests.jsonl", r"\requests.jsonl"] {
        fixture.main(&fixture.config_for_log(Path::new(invalid)));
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
        "api_keys: {}\nupstream_auths:\n  demo:\n    username: fictional-user\n    password: fictional-password",
        0o600,
    );
    let candidate = load_config(&fixture.main).unwrap();
    assert_eq!(
        candidate.config().static_config.secrets_file.as_deref(),
        Some(fixture.root.join("credentials.yaml").as_path())
    );
    let auth = candidate.config().upstream.auth.as_ref().unwrap();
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
    assert!(load_config(&fixture.main).is_ok());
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
fn rejects_log_file_identity_conflicts() {
    let fixture = Fixture::new();
    fixture.write("credentials.yaml", EMPTY_CREDENTIALS, 0o600);
    let upstream_ca = fixture.write("upstream-ca.pem", "fictional CA material", 0o600);
    fs::create_dir(fixture.root.join("certs")).unwrap();
    fs::create_dir(fixture.root.join("keys")).unwrap();
    fixture.write("certs/root.pem", "fictional certificate", 0o600);
    fixture.write("keys/root.key", "fictional private key", 0o600);
    #[cfg(unix)]
    fs::create_dir(fixture.root.join("logs")).unwrap();
    for requests in [
        "config.yaml",
        "policy.yaml",
        "credentials.yaml",
        "upstream-ca.pem",
        "certs/root.pem",
        "keys/root.key",
        #[cfg(unix)]
        "logs/../config.yaml",
    ] {
        let mut config = fixture.with_ca(fixture.config_with_log(requests));
        config["provider_auth"]["upstream_ca_file"] = path_value(&upstream_ca);
        fixture.main(&fixture.with_secrets(config, "credentials.yaml"));
        let candidate = load_config(&fixture.main).unwrap();
        assert!(
            matches!(
                candidate.check_existing_log(),
                Err(Error::Config("request log conflicts with another opened file"))
            ),
            "{requests}"
        );
        let log_path = candidate.config().static_config.logging.request.file.clone();
        let before = fs::read(&log_path).unwrap();
        assert!(matches!(
            candidate.open_request_log(),
            Err(Error::Config("request log conflicts with another opened file"))
        ));
        assert_eq!(fs::read(&log_path).unwrap(), before);
    }
}

#[test]
fn ca_configuration_is_optional_with_required_paths() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config());
    let candidate = load_config(&fixture.main).unwrap();
    let config = candidate.config();
    assert!(config.static_config.provider_tls.ca.is_none());
    assert_eq!(config.static_config.provider_tls.ca_status, CaStatus::Absent);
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
    let config = candidate.config();
    let ca = config.static_config.provider_tls.ca.as_ref().unwrap();
    assert_eq!(ca.cert_file, cert);
    assert_eq!(ca.key_file, key);
    assert_eq!(config.static_config.provider_tls.ca_status, CaStatus::Absent);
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

#[cfg(unix)]
#[test]
fn rejects_existing_symlink_conflicts() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config_with_log("alias.yaml"));
    symlink(&fixture.main, fixture.root.join("alias.yaml")).unwrap();
    let candidate = load_config(&fixture.main).unwrap();
    assert!(matches!(
        candidate.check_existing_log(),
        Err(Error::Config("request log conflicts with another opened file"))
    ));
}

#[test]
fn rejects_hard_link_log_conflicts_without_truncation() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config_with_log("alias.yaml"));
    fs::hard_link(&fixture.main, fixture.root.join("alias.yaml")).unwrap();
    let before = fs::read(&fixture.main).unwrap();
    let candidate = load_config(&fixture.main).unwrap();
    assert!(matches!(
        candidate.check_existing_log(),
        Err(Error::Config("request log conflicts with another opened file"))
    ));
    assert!(matches!(
        candidate.open_request_log(),
        Err(Error::Config("request log conflicts with another opened file"))
    ));
    assert_eq!(fs::read(&fixture.main).unwrap(), before);
}

#[test]
fn readonly_inputs_can_share_an_identity() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("certs")).unwrap();
    fs::create_dir(fixture.root.join("keys")).unwrap();
    let cert = fixture.write("certs/root.pem", "fictional CA certificate", 0o600);
    fixture.write("keys/root.key", "fictional CA key", 0o600);
    let mut config = fixture.with_ca(fixture.config());
    config["provider_auth"]["upstream_ca_file"] = path_value(&cert);
    fixture.main(&config);
    assert!(load_config(&fixture.main).is_ok());
}

#[test]
fn request_log_open_preserves_existing_records() {
    use std::io::Write;

    let fixture = Fixture::new();
    fixture.main(&fixture.config_with_log("requests.jsonl"));
    let path = fixture.write("requests.jsonl", "existing record\n", 0o644);
    let candidate = load_config(&fixture.main).unwrap();
    candidate.check_existing_log().unwrap();
    let (config, mut log) = candidate.open_request_log().unwrap();
    assert_eq!(config.static_config.logging.request.file, path);
    assert_eq!(fs::read_to_string(&path).unwrap(), "existing record\n");
    log.write_all(b"new record\n").unwrap();
    log.flush().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "existing record\nnew record\n");
}

#[cfg(unix)]
#[test]
fn rejects_writable_request_log_modes() {
    let fixture = Fixture::new();
    fixture.main(&fixture.config_with_log("requests.jsonl"));
    let path = fixture.write("requests.jsonl", "existing record\n", 0o664);
    for mode in [0o664, 0o646] {
        set_mode(&path, mode);
        let candidate = load_config(&fixture.main).unwrap();
        assert!(matches!(
            candidate.check_existing_log(),
            Err(Error::File {
                role: FileRole::RequestLog,
                message: "invalid Unix mode for",
                ..
            })
        ));
        assert!(matches!(
            candidate.open_request_log(),
            Err(Error::File {
                role: FileRole::RequestLog,
                message: "invalid Unix mode for",
                ..
            })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "existing record\n");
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
    for path in ["missing.yaml", "logs"] {
        assert!(!fixture.root.join(path).exists());
    }
}
