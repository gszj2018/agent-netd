use super::*;

#[test]
fn curl_hint_uses_the_bound_port_and_resolves_only_wildcards_to_loopback() {
    let domain = DomainName::parse("Bench.test.").unwrap();
    for (address, resolve) in [
        ("0.0.0.0:8443", "bench.test:8443:127.0.0.1"),
        ("192.0.2.8:8443", "bench.test:8443:192.0.2.8"),
        ("[::]:8443", "\"bench.test:8443:[::1]\""),
        ("[2001:db8::8]:8443", "\"bench.test:8443:[2001:db8::8]\""),
    ] {
        let mut output = Vec::new();
        print_hint(&mut output, address.parse().unwrap(), &domain).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.lines().next().unwrap().contains(address));
        assert!(output.ends_with(&format!(
            "\ncurl --out-null -k --resolve {resolve} https://bench.test:8443/benchmark.bin\n"
        )));
    }
}

#[test]
fn platform_optimization_only_selects_rio_on_windows() {
    for optimize in [false, true] {
        let config = backend_config(optimize);
        assert_eq!(config.enabled, cfg!(windows) && optimize);
        assert_eq!(config.rio.is_some(), config.enabled);
        #[cfg(windows)]
        if config.enabled {
            crate::config::platform::rio_settings(&config, MAX_CONNECTIONS).unwrap();
        }
    }
}
