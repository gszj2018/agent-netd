use std::{fs, path::Path};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use support::e2e::run_cli;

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
    write_file(&policy, include_str!("../configs/policy.yaml"));
    let cert = root.join("ca.crt");
    let key = root.join("ca.key");
    let log = root.join("requests.jsonl");
    let text = include_str!("../configs/config.yaml")
        .replace(
            "\"/var/log/agent-netd/requests.jsonl\"",
            &format!("{:?}", log.to_str().unwrap()),
        )
        .replace(
            "\"/etc/agent-netd/policy.yaml\"",
            &format!("{:?}", policy.to_str().unwrap()),
        );
    let with_ca = text.replace(
        "provider_auth: {}\n",
        &format!(
            "provider_auth:\n  ca:\n    cert_file: {:?}\n    key_file: {:?}\n",
            cert.to_str().unwrap(),
            key.to_str().unwrap()
        ),
    );
    let assert_failure = |expected: &str, config_text: &str| {
        let output = run_cli(&root, &["ca", "--config", "config.yaml"]);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "expected {expected:?}, got {stderr:?}");
        assert_eq!(fs::read_to_string(&config).unwrap(), config_text);
        assert!(!log.exists());
    };

    write_file(&config, &text);
    assert_failure("ca requires provider_auth.ca", &text);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);

    write_file(&config, &with_ca);
    assert_failure("not implemented in this development stage: CA generation", &with_ca);
    assert!(!cert.exists());
    assert!(!key.exists());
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
    assert_failure("CA output already exists; refusing to overwrite", &with_ca);
    assert_eq!(fs::read_to_string(&cert).unwrap(), "fictional CA certificate");
    assert_eq!(fs::read_to_string(&key).unwrap(), "fictional CA key");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 4);
}
