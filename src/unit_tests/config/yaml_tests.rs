use super::*;

#[test]
fn credential_parse_errors_are_redacted() {
    for text in [
        "upstream_auths: {}\napi_keys:\n  test:\n    fictional-unknown-field: 'fictional-key'",
        "upstream_auths: {}\napi_keys: fictional-key",
        "api_keys: {}\nupstream_auths:\n  test: fictional-password",
    ] {
        let error = parse_credentials(text).err().unwrap();
        let output = format!("{error} {error:?}");
        assert!(!output.contains("fictional-"));
        assert!(output.contains("invalid YAML in credentials"));
        assert!(matches!(
            error,
            Error::RedactedYaml {
                role: FileRole::Credentials,
                ..
            }
        ));
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn redacted_error_preserves_line_and_column() {
    let error = parse_credentials("api_keys: @fictional-key").err().unwrap();
    assert!(matches!(
        &error,
        Error::RedactedYaml { role: FileRole::Credentials, location } if location == " at line 1, column 11"
    ));
    assert_eq!(error.to_string(), "invalid YAML in credentials at line 1, column 11");

    let error = parse_credentials("api_keys: {}\nupstream_auths: {}\n---\napi_keys: {}\nupstream_auths: {}")
        .err()
        .unwrap();
    assert!(matches!(
        &error,
        Error::RedactedYaml { role: FileRole::Credentials, location } if location.is_empty()
    ));
    assert_eq!(error.to_string(), "invalid YAML in credentials");
}

#[test]
fn ordinary_parse_errors_retain_details() {
    let error = parse::<bool>("invalid-boolean", FileRole::MainConfig).unwrap_err();
    assert!(error.to_string().contains("invalid-boolean"));
    assert!(matches!(
        error,
        Error::Yaml {
            role: FileRole::MainConfig,
            ..
        }
    ));
    assert!(std::error::Error::source(&error).is_some());
}
