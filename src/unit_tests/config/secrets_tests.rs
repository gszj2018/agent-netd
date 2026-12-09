use super::*;

#[test]
fn api_key_validation_and_secret_debug() {
    let file: Credentials = yaml_serde::from_str("api_keys:\n  test:\n    value: fictional-key").unwrap();
    file.validate().unwrap();
    assert!(file.upstream_auths.is_empty());
    assert!(!format!("{:?}", file.api_keys["test"]).contains("fictional-key"));
    let file: Credentials = yaml_serde::from_str("upstream_auths: {}\napi_keys:\n  test:\n    value: ''").unwrap();
    assert!(file.validate().is_err());
}

#[test]
fn credentials_require_entry_fields() {
    for missing in [
        "api_keys:\n  test: {}",
        "api_keys:\n  test:\n    unknown: fictional",
        "upstream_auths:\n  test:\n    username: fictional-user",
        "upstream_auths:\n  test:\n    password: fictional-password",
    ] {
        assert!(yaml_serde::from_str::<Credentials>(missing).is_err(), "{missing}");
    }
}

#[test]
fn credential_tables_default_to_empty() {
    for text in [
        "",
        "{}",
        "api_keys: {}",
        "upstream_auths: {}",
        "api_keys: {}\nupstream_auths: {}",
    ] {
        let file: Credentials = yaml_serde::from_str(text).unwrap();
        assert!(file.validate().is_ok());
        assert!(file.api_keys.is_empty());
        assert!(file.upstream_auths.is_empty());
    }
}

#[test]
fn upstream_limits_and_secret_debug() {
    let mut file: Credentials =
        yaml_serde::from_str("upstream_auths:\n  test:\n    username: demo-user\n    password: demo-password").unwrap();
    file.validate().unwrap();
    assert!(file.api_keys.is_empty());
    let debug = format!("{:?}", file.upstream_auths["test"]);
    assert!(debug.contains("demo-user"));
    assert!(!debug.contains("demo-password"));
    for length in [0, 1, 255, 256] {
        file.upstream_auths.get_mut("test").unwrap().username = "a".repeat(length);
        assert_eq!(file.validate().is_ok(), (1..=255).contains(&length));
    }
    file.upstream_auths.get_mut("test").unwrap().username = "demo-user".into();
    for length in [0, 1, 255, 256] {
        file.upstream_auths.get_mut("test").unwrap().password = SecretString::from("a".repeat(length));
        assert_eq!(file.validate().is_ok(), (1..=255).contains(&length));
    }
}
