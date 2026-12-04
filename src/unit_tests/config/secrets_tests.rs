use super::*;

#[test]
fn api_key_validation_and_secret_debug() {
    let file: Credentials =
        yaml_serde::from_str("upstream_auths: {}\napi_keys:\n  test:\n    value: fictional-key").unwrap();
    file.validate().unwrap();
    assert!(!format!("{:?}", file.api_keys["test"]).contains("fictional-key"));
    let file: Credentials = yaml_serde::from_str("upstream_auths: {}\napi_keys:\n  test:\n    value: ''").unwrap();
    assert!(file.validate().is_err());
}

#[test]
fn credentials_require_explicit_tables_and_fields() {
    for missing in [
        "",
        "api_keys: {}",
        "upstream_auths: {}",
        "upstream_auths: {}\napi_keys:\n  test: {}",
        "upstream_auths: {}\napi_keys:\n  test:\n    unknown: fictional",
        "api_keys: {}\nupstream_auths:\n  test:\n    username: fictional-user",
    ] {
        assert!(yaml_serde::from_str::<Credentials>(missing).is_err(), "{missing}");
    }
    let file: Credentials = yaml_serde::from_str("api_keys: {}\nupstream_auths: {}").unwrap();
    assert!(file.validate().is_ok());
}

#[test]
fn rejects_ambiguous_header_values() {
    for value in ["", " with-space", "with-space ", "a\rb", "a\nb", "a\0b", "a\tb"] {
        assert!(!valid_header_value(value));
    }
    assert!(valid_header_value("fictional-key"));
    assert!(!valid_header_value(&"a".repeat(MAX_HEADER_VALUE_BYTES + 1)));
}

#[test]
fn upstream_limits_and_secret_debug() {
    let mut file: Credentials = yaml_serde::from_str(
        "api_keys: {}\nupstream_auths:\n  test:\n    username: demo-user\n    password: demo-password",
    )
    .unwrap();
    file.validate().unwrap();
    let debug = format!("{:?}", file.upstream_auths["test"]);
    assert!(debug.contains("demo-user"));
    assert!(!debug.contains("demo-password"));
    for length in [0, 1, 255, 256] {
        file.upstream_auths.get_mut("test").unwrap().username = "a".repeat(length);
        assert_eq!(file.validate().is_ok(), (1..=255).contains(&length));
    }
    file.upstream_auths.get_mut("test").unwrap().username = "demo-user".into();
    for length in [0, 1, 255, 256] {
        file.upstream_auths.get_mut("test").unwrap().password = SecretValue("a".repeat(length));
        assert_eq!(file.validate().is_ok(), (1..=255).contains(&length));
    }
}
