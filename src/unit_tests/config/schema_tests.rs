use serde::de::DeserializeOwned;

use crate::{
    error::{Error, FileRole},
    unit_test_kit::support::{sample_config, sample_policy},
};

use super::{super::yaml::parse, *};

fn requires_fields<T: DeserializeOwned>(sample: &str, role: FileRole) {
    // Removing any active field must invalidate the configuration, including
    // empty arrays, empty maps, and explicitly disabled feature flags.
    for (index, line) in sample.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.ends_with(':') || !trimmed.contains(':') {
            continue;
        }
        let missing = sample
            .lines()
            .enumerate()
            .filter_map(|(i, line)| (index != i).then_some(line))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            matches!(parse::<T>(&missing, role), Err(Error::Yaml { .. })),
            "missing {line}"
        );
    }
    assert!(parse::<T>("", role).is_err());
}

#[test]
fn requires_all_non_optional_config_fields() {
    requires_fields::<ConfigFile>(&sample_config(), FileRole::MainConfig);
    requires_fields::<PolicyFile>(&sample_policy(), FileRole::Policy);
}

#[test]
fn rejects_invalid_yaml_documents() {
    let sample = sample_config();
    for invalid in [
        "server: [".to_owned(),
        format!("{sample}\n---\n{sample}"),
        sample.replace("server:\n", "server:\n  listen: '127.0.0.1:1081'\n"),
    ] {
        assert!(matches!(
            parse::<ConfigFile>(&invalid, FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
    let sample = sample_policy();
    for invalid in [
        "acl: [".to_owned(),
        format!("{sample}\n---\n{sample}"),
        sample.replace("acl:\n", "acl:\n  default: 'deny'\n"),
    ] {
        assert!(matches!(
            parse::<PolicyFile>(&invalid, FileRole::Policy),
            Err(Error::Yaml { .. })
        ));
    }
}

#[test]
fn rejects_invalid_logging_enums() {
    let sample = sample_config();
    for (from, to) in [
        ("level: \"info\"", "level: invalid"),
        ("format: \"text\"", "format: invalid"),
    ] {
        assert!(matches!(
            parse::<ConfigFile>(&sample.replace(from, to), FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
}

#[test]
fn rejects_malformed_provider_target_schema() {
    for invalid in [
        "mapping: {}",
        "auth:\n  kind: bearer",
        "auth: {}\nmapping: {}",
        "auth:\n  kind: header\nmapping: {}",
        "auth:\n  kind: header\n  header: X-API-Key",
        "auth:\n  kind: invalid\nmapping: {}",
        "auth:\n  kind: bearer\n  header: X-API-Key\nmapping: {}",
        "auth:\n  kind: bearer\nmapping: []",
    ] {
        assert!(matches!(
            parse::<ProviderTarget>(invalid, FileRole::Policy),
            Err(Error::Yaml { .. })
        ));
    }
}
