use std::{fs, path::Path};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use support::{
    config::{path_value, sample_config, sample_policy, yaml_text},
    e2e::run_cli,
};

mod support;

fn write_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn ca_requires_unused_outputs() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config = root.join("config.yaml");
    let policy = root.join("policy.yaml");
    write_file(&policy, &yaml_text(&sample_policy()));
    let cert = root.join("ca.crt");
    let key = root.join("ca.key");
    let main = sample_config(&policy);
    let text = yaml_text(&main);
    let mut with_ca = main;
    with_ca["provider_auth"]["ca"]["cert_file"] = path_value(&cert);
    with_ca["provider_auth"]["ca"]["key_file"] = path_value(&key);
    let with_ca = yaml_text(&with_ca);
    let assert_failure = |expected: &str, config_text: &str| {
        let output = run_cli(&root, &["ca", "--config", "config.yaml"]);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "expected {expected:?}, got {stderr:?}");
        assert_eq!(fs::read_to_string(&config).unwrap(), config_text);
    };

    write_file(&config, &text);
    assert_failure("ca requires provider_auth.ca", &text);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);

    write_file(&config, &with_ca);
    let output = run_cli(&root, &["ca", "--config", "config.yaml"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let created_cert = fs::read_to_string(&cert).unwrap();
    let created_key = fs::read_to_string(&key).unwrap();
    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(fs::metadata(&cert).unwrap().permissions().mode() & 0o022, 0);
    }
    assert_eq!(
        run_cli(&root, &["check", "--config", "config.yaml"]).status.code(),
        Some(0)
    );
    assert_failure("CA output already exists; refusing to overwrite", &with_ca);
    assert_eq!(fs::read_to_string(&cert).unwrap(), created_cert);
    assert_eq!(fs::read_to_string(&key).unwrap(), created_key);
    fs::remove_file(&cert).unwrap();
    fs::remove_file(&key).unwrap();
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);

    for (existing, missing) in [(&cert, &key), (&key, &cert)] {
        write_file(existing, "fictional CA material");
        assert_failure("incomplete CA certificate/key pair", &with_ca);
        assert_eq!(fs::read_to_string(existing).unwrap(), "fictional CA material");
        assert!(!missing.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
        fs::remove_file(existing).unwrap();
    }

    write_file(&cert, "fictional CA certificate");
    write_file(&key, "fictional CA key");
    assert_failure("TLS:", &with_ca);
    assert_eq!(fs::read_to_string(&cert).unwrap(), "fictional CA certificate");
    assert_eq!(fs::read_to_string(&key).unwrap(), "fictional CA key");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
}
