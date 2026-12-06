use super::*;

#[test]
fn parser_enforces_command_arguments() {
    for args in [
        vec!["agent-netd", "check"],
        vec!["agent-netd", "ca"],
        vec![
            "agent-netd",
            "ca",
            "--config",
            "config.yaml",
            "--rpc-tcp",
            "127.0.0.1:1082",
        ],
        vec!["agent-netd", "ca", "--config", "config.yaml", "--config", "other.yaml"],
        vec![
            "agent-netd",
            "check",
            "--config",
            "config.yaml",
            "--rpc-tcp",
            "127.0.0.1:1082",
        ],
        vec![
            "agent-netd",
            "serve",
            "--config",
            "config.yaml",
            "--rpc-tcp",
            "127.0.0.1:1082",
            "--rpc-unix",
            "rpc.sock",
        ],
        vec![
            "agent-netd",
            "serve",
            "--config",
            "config.yaml",
            "--rpc-tcp",
            "127.0.0.1:1082",
            "--rpc-systemd",
        ],
        vec![
            "agent-netd",
            "serve",
            "--config",
            "config.yaml",
            "--rpc-tcp",
            "127.0.0.1:1082",
            "--rpc-tcp",
            "127.0.0.1:1083",
        ],
        vec!["agent-netd", "reload", "--rpc-systemd"],
        vec!["agent-netd", "reload", "--config", "config.yaml"],
        vec!["agent-netd", "reload", "--rpc-tcp", "example.net:1082"],
    ] {
        assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
    }
}

#[test]
fn rpc_modes_and_required_reload_endpoint() {
    let cli = Cli::try_parse_from(["agent-netd", "serve", "--config", "config.yaml"]).unwrap();
    let Command::Serve { rpc, rpc_systemd, .. } = cli.command else {
        panic!("expected serve");
    };
    assert_eq!(rpc.endpoint(rpc_systemd).unwrap(), None);
    let cli = Cli::try_parse_from(["agent-netd", "reload"]).unwrap();
    assert!(matches!(cli.execute(), Err(Error::Config(_))));
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-tcp", "127.0.0.1:0"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert!(rpc.endpoint(false).is_err());
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-tcp", "127.0.0.1:1082"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert_eq!(
        rpc.endpoint(false).unwrap(),
        Some(RpcEndpoint::Tcp("127.0.0.1:1082".parse().unwrap()))
    );
}

#[test]
fn ca_accepts_config_argument() {
    let cli = Cli::try_parse_from(["agent-netd", "ca", "--config", "config.yaml"]).unwrap();
    assert!(matches!(cli.command, Command::Ca { config } if config == std::path::Path::new("config.yaml")));
}

#[cfg(unix)]
#[test]
fn unix_endpoint_requires_absolute_path() {
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-unix", "rpc.sock"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert!(matches!(
        rpc.endpoint(false),
        Err(Error::Config("path must be absolute"))
    ));

    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-unix", "/run/agent-netd.sock"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert_eq!(
        rpc.endpoint(false).unwrap(),
        Some(RpcEndpoint::Unix("/run/agent-netd.sock".into()))
    );

    let path = "/run/agent-netd/../agent-netd.sock";
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-unix", path]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    let Some(RpcEndpoint::Unix(endpoint)) = rpc.endpoint(false).unwrap() else {
        panic!("expected Unix endpoint");
    };
    assert_eq!(endpoint.as_os_str(), path);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_systemd_endpoint() {
    let cli = Cli::try_parse_from(["agent-netd", "serve", "--config", "config.yaml", "--rpc-systemd"]).unwrap();
    let Command::Serve { rpc, rpc_systemd, .. } = cli.command else {
        panic!("expected serve");
    };
    assert_eq!(rpc.endpoint(rpc_systemd).unwrap(), Some(RpcEndpoint::Systemd));
}

#[cfg(target_os = "linux")]
#[test]
fn stage_two_rejects_current_process_activation() {
    let pid = std::process::id().to_string();
    assert!(check_inactive_systemd(None, None).is_ok());
    assert!(check_inactive_systemd(Some(pid.clone().into()), Some("0".into())).is_ok());
    assert!(matches!(
        check_inactive_systemd(Some(pid.clone().into()), Some("1".into())),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        check_inactive_systemd(Some(pid.clone().into()), None),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        check_inactive_systemd(Some(pid.into()), Some("invalid".into())),
        Err(Error::Config(_))
    ));
}

#[cfg(windows)]
#[test]
fn named_pipe_requires_local_namespace() {
    for name in [r"\\remote\pipe\test", r"\\.\pipe\", "test"] {
        let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-named-pipe", name]).unwrap();
        let Command::Reload { rpc } = cli.command else {
            panic!("expected reload");
        };
        assert!(rpc.endpoint(false).is_err());
    }
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-named-pipe", r"\\.\pipe\test"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert_eq!(
        rpc.endpoint(false).unwrap(),
        Some(RpcEndpoint::NamedPipe(r"\\.\pipe\test".into()))
    );
}
