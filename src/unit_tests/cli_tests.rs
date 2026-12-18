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
fn benchmark_endpoints_and_send_sizes() {
    let cli = Cli::try_parse_from(["agent-netd", "bench-server", "--listen", "[::1]:0"]).unwrap();
    let Command::BenchServer { listen, options } = cli.command else {
        panic!("expected benchmark server");
    };
    assert_eq!(listen, "[::1]:0".parse().unwrap());
    assert!(options.send.is_none());

    for size in ["1", "16777216"] {
        let cli = Cli::try_parse_from([
            "agent-netd",
            "bench-client",
            "--target",
            "Bench.example:9000",
            "--socks5",
            "127.0.0.1:1080",
            "--send",
            size,
        ])
        .unwrap();
        let Command::BenchClient {
            target,
            socks5,
            options,
        } = cli.command
        else {
            panic!("expected benchmark client");
        };
        assert_eq!(target, Destination::parse_endpoint("bench.example:9000").unwrap());
        assert_eq!(socks5, Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(options.send, Some(size.parse().unwrap()));
    }
    for args in [
        vec!["bench-server"],
        vec!["bench-client"],
        vec!["bench-client", "--target", "localhost:0"],
        vec!["bench-client", "--target", "localhost:9000", "--socks5", "127.0.0.1:0"],
        vec!["bench-server", "--listen", "127.0.0.1:0", "--send"],
        vec!["bench-server", "--listen", "127.0.0.1:0", "--send", "0"],
        vec!["bench-client", "--target", "localhost:9000", "--send", "16777217"],
    ] {
        assert!(
            Cli::try_parse_from(std::iter::once("agent-netd").chain(args.iter().copied())).is_err(),
            "{args:?}"
        );
    }
}

#[test]
fn https_benchmark_requires_a_domain_address_and_bounded_file_size() {
    let args = [
        "agent-netd",
        "bench-https-server",
        "--listen",
        "[::1]:0",
        "--domain",
        "Bench.test.",
        "--size",
        "1",
    ];
    let Command::BenchHttpsServer {
        listen,
        domain,
        size,
        ca_cert,
        h2,
        optimize,
    } = Cli::try_parse_from(args).unwrap().command
    else {
        panic!("expected HTTPS benchmark server");
    };
    assert_eq!(listen, "[::1]:0".parse().unwrap());
    assert_eq!(domain.as_str(), "bench.test");
    assert_eq!(size, 1);
    assert!(ca_cert.is_none() && !h2 && !optimize);

    let options = ["17179869184", "--ca-cert", "ca.pem", "--h2", "--optimize"];
    let cli = Cli::try_parse_from(args[..7].iter().copied().chain(options)).unwrap();
    let Command::BenchHttpsServer {
        size,
        ca_cert,
        h2,
        optimize,
        ..
    } = cli.command
    else {
        panic!("expected HTTPS benchmark server");
    };
    assert_eq!(size, 16_u64 << 30);
    assert_eq!(ca_cert, Some(PathBuf::from("ca.pem")));
    assert!(h2 && optimize);
    for index in [2, 4, 6] {
        let mut missing = args.to_vec();
        missing.drain(index..index + 2);
        assert!(Cli::try_parse_from(missing).is_err());
    }
    for (index, value) in [
        (3, "127.0.0.1"),
        (5, "127.0.0.1"),
        (5, "*.test"),
        (7, "0"),
        (7, "17179869185"),
        (7, "18446744073709551616"),
    ] {
        let mut invalid = args;
        invalid[index] = value;
        assert!(Cli::try_parse_from(invalid).is_err(), "{invalid:?}");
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
fn unix_endpoint_accepts_relative_and_absolute_paths() {
    let cli = Cli::try_parse_from(["agent-netd", "reload", "--rpc-unix", "rpc.sock"]).unwrap();
    let Command::Reload { rpc } = cli.command else {
        panic!("expected reload");
    };
    assert_eq!(rpc.endpoint(false).unwrap(), Some(RpcEndpoint::Unix("rpc.sock".into())));

    let rpc = RpcOptions {
        rpc_tcp: None,
        rpc_unix: Some(PathBuf::new()),
        rpc_named_pipe: None,
    };
    assert!(rpc.endpoint(false).is_err());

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
