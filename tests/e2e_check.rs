use std::fs;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use support::e2e::run_cli;

mod support;

#[test]
fn check_is_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let project = root.join("project");
    fs::create_dir(&project).unwrap();
    let config = project.join("config.yaml");
    let text = include_str!("../configs/config.yaml").replace(
        "\"/var/log/agent-netd/requests.jsonl\"",
        &format!("{:?}", project.join("requests.jsonl").to_str().unwrap()),
    );
    fs::write(&config, &text).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let config_arg = config.to_str().unwrap();
    let run = |args: &[&str]| run_cli(&root, args).status.code();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    assert_eq!(run(&["check", "--config", "project/config.yaml"]), Some(0));
    assert_eq!(run(&["ca", "--config", "project/config.yaml"]), Some(1));
    assert_eq!(fs::read_dir(&project).unwrap().count(), 1);
    assert_eq!(fs::read_to_string(&config).unwrap(), text);

    // Later-stage features must fail before any listener or request-log preparation.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = reservation.local_addr().unwrap().to_string();
    let service_text = text.replace("127.0.0.1:1080", &listen);
    fs::write(&config, service_text.replace("enabled: false", "enabled: true")).unwrap();
    let output = run_cli(&root, &["serve", "--config", config_arg]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("UDP ASSOCIATE"));
    assert!(!project.join("requests.jsonl").exists());

    // A configured upstream is accepted by static checks without connecting to it.
    let with_upstream = service_text.replace("upstream:\n", &format!("upstream:\n  socks: '{listen}'\n"));
    fs::write(&config, with_upstream).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    reservation.set_nonblocking(true).unwrap();
    assert_eq!(reservation.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert!(!project.join("requests.jsonl").exists());
    fs::write(&config, &service_text).unwrap();
    let output = run_cli(&root, &["serve", "--config", config_arg, "--rpc-tcp", &listen]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("RPC service"));
    drop(reservation);
    assert_eq!(fs::read_dir(&project).unwrap().count(), 1);

    let conflicting = text.replace(
        &format!("{:?}", project.join("requests.jsonl").to_str().unwrap()),
        &format!("{config_arg:?}"),
    );
    fs::write(&config, &conflicting).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(1));
    assert_eq!(fs::read_to_string(&config).unwrap(), conflicting);
    fs::write(&config, text.replace("default: \"deny\"", "default: \"invalid\"")).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(1));
    assert_eq!(fs::read_dir(&project).unwrap().count(), 1);

    let cert = project.join("ca.crt");
    let key = project.join("ca.key");
    let with_ca = text.replace(
        "provider_auth:\n",
        &format!(
            "provider_auth:\n  ca:\n    cert_file: {:?}\n    key_file: {:?}\n",
            cert.to_str().unwrap(),
            key.to_str().unwrap()
        ),
    );
    fs::write(&config, &with_ca).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    let with_target = with_ca.replace(
        "  targets: {}",
        "  targets:\n    api.example.com:\n      auth:\n        kind: bearer\n      mapping: {}",
    );
    fs::write(&config, &with_target).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(1));
    assert!(!cert.exists());
    assert!(!key.exists());

    fs::write(&cert, "fictional certificate").unwrap();
    fs::write(&key, "fictional key").unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    for configured in [&with_ca, &with_target] {
        fs::write(&config, configured).unwrap();
        assert_eq!(run(&["check", "--config", config_arg]), Some(1));
        assert_eq!(fs::read_to_string(&config).unwrap(), *configured);
    }
    assert_eq!(fs::read_to_string(&cert).unwrap(), "fictional certificate");
    assert_eq!(fs::read_to_string(&key).unwrap(), "fictional key");
    assert!(!project.join("requests.jsonl").exists());
    assert_eq!(fs::read_dir(&project).unwrap().count(), 3);
}
