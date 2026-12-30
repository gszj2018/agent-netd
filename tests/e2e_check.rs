use std::fs;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use support::{
    config::{path_value, sample_config, sample_policy, yaml_text},
    e2e::run_cli,
};

mod support;

#[test]
fn check_is_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let project = root.join("project");
    fs::create_dir(&project).unwrap();
    let config = project.join("config.yaml");
    let policy = project.join("policy.yaml");
    let initial_policy = sample_policy();
    let policy_text = yaml_text(&initial_policy);
    let main = sample_config(&policy);
    let text = yaml_text(&main);
    fs::write(&config, &text).unwrap();
    fs::write(&policy, &policy_text).unwrap();
    #[cfg(unix)]
    for path in [&config, &policy] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config_arg = config.to_str().unwrap();
    let run = |args: &[&str]| run_cli(&root, args).status.code();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    assert_eq!(run(&["check", "--config", "project/config.yaml"]), Some(0));
    assert_eq!(run(&["ca", "--config", "project/config.yaml"]), Some(1));
    assert_eq!(fs::read_dir(&project).unwrap().count(), 2);
    assert_eq!(fs::read_to_string(&config).unwrap(), text);
    assert_eq!(fs::read_to_string(&policy).unwrap(), policy_text);

    // Reserve the configured port to establish that check does not listen.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = reservation.local_addr().unwrap().to_string();
    let mut service_config = main.clone();
    service_config["server"]["listen"] = listen.clone().into();
    fs::write(&config, yaml_text(&service_config)).unwrap();
    let mut udp_policy = initial_policy.clone();
    udp_policy["udp"]["enabled"] = true.into();
    fs::write(&policy, yaml_text(&udp_policy)).unwrap();
    // UDP is now supported; check still validates configuration without binding sockets.
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    assert_eq!(fs::read_to_string(&policy).unwrap(), yaml_text(&udp_policy));
    let output = run_cli(&root, &["serve", "--config", config_arg]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("bind SOCKS5 listener"));

    // A configured upstream is accepted by static checks without connecting to it.
    let mut with_upstream = initial_policy.clone();
    with_upstream["upstream"]["socks"] = listen.clone().into();
    fs::write(&policy, yaml_text(&with_upstream)).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    reservation.set_nonblocking(true).unwrap();
    assert_eq!(reservation.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    fs::write(&policy, &policy_text).unwrap();
    let socks = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_addr = socks.local_addr().unwrap();
    service_config["server"]["listen"] = socks_addr.to_string().into();
    fs::write(&config, yaml_text(&service_config)).unwrap();
    drop(socks);
    let output = run_cli(&root, &["serve", "--config", config_arg, "--rpc-tcp", &listen]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("bind RPC listener"));
    assert!(std::net::TcpListener::bind(socks_addr).is_ok());
    drop(reservation);
    assert_eq!(fs::read_dir(&project).unwrap().count(), 2);

    let mut disabled = main.clone();
    disabled["logging"]["access"]["enabled"] = false.into();
    let disabled = yaml_text(&disabled);
    fs::write(&config, &disabled).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    assert_eq!(fs::read_to_string(&config).unwrap(), disabled);
    fs::write(&config, &text).unwrap();
    let mut invalid_policy = initial_policy.clone();
    invalid_policy["acl"]["default"] = "invalid".into();
    fs::write(&policy, yaml_text(&invalid_policy)).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(1));
    assert_eq!(fs::read_dir(&project).unwrap().count(), 2);
    fs::write(&policy, &policy_text).unwrap();

    let cert = project.join("ca.crt");
    let key = project.join("ca.key");
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut with_ca = main;
    with_ca["server"]["listen"] = reservation.local_addr().unwrap().to_string().into();
    with_ca["logging"]["error"]["format"] = "json".into();
    with_ca["provider_auth"]["ca"]["cert_file"] = path_value(&cert);
    with_ca["provider_auth"]["ca"]["key_file"] = path_value(&key);
    let with_ca = yaml_text(&with_ca);
    fs::write(&config, &with_ca).unwrap();
    assert_eq!(run(&["check", "--config", config_arg]), Some(0));
    let mut with_target = initial_policy;
    with_target["provider_auth"]["targets"]["api.example.com"] =
        yaml_serde::from_str("auth: { kind: bearer }\nmapping: {}").unwrap();
    let with_target = yaml_text(&with_target);
    fs::write(&policy, &with_target).unwrap();
    let check = run_cli(&root, &["check", "--config", config_arg]);
    assert_eq!(check.status.code(), Some(1));
    let message = String::from_utf8(check.stderr).unwrap();
    assert!(message.contains("requires an existing CA"));
    // The CA error must use the configured diagnostics and take precedence over the occupied listen address.
    let serve = run_cli(&root, &["serve", "--config", config_arg]);
    assert_eq!(serve.status.code(), Some(1));
    assert!(serve.stdout.is_empty());
    let event: serde_json::Value = serde_json::from_slice(&serve.stderr).unwrap();
    assert_eq!(event["level"], "ERROR");
    assert_eq!(event["fields"]["error"], message.trim());
    drop(reservation);
    assert!(!cert.exists());
    assert!(!key.exists());

    fs::write(&cert, "fictional certificate").unwrap();
    fs::write(&key, "fictional key").unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    for configured in [&policy_text, &with_target] {
        fs::write(&policy, configured).unwrap();
        assert_eq!(run(&["check", "--config", config_arg]), Some(1));
        assert_eq!(fs::read_to_string(&config).unwrap(), with_ca);
        assert_eq!(fs::read_to_string(&policy).unwrap(), *configured);
    }
    assert_eq!(fs::read_to_string(&cert).unwrap(), "fictional certificate");
    assert_eq!(fs::read_to_string(&key).unwrap(), "fictional key");
    assert_eq!(fs::read_dir(&project).unwrap().count(), 4);

    fs::remove_file(&cert).unwrap();
    fs::remove_file(&key).unwrap();
    assert_eq!(run(&["ca", "--config", config_arg]), Some(0));
    let original_cert = fs::read(&cert).unwrap();
    let original_key = fs::read(&key).unwrap();
    for configured in [&policy_text, &with_target] {
        fs::write(&policy, configured).unwrap();
        assert_eq!(run(&["check", "--config", config_arg]), Some(0));
        assert_eq!(fs::read(&cert).unwrap(), original_cert);
        assert_eq!(fs::read(&key).unwrap(), original_key);
    }
    assert_eq!(fs::read_dir(&project).unwrap().count(), 4);
}
