use serde::de::DeserializeOwned;
use yaml_serde::Value;

use crate::{
    error::{Error, FileRole},
    unit_test_kit::support::{sample_config, sample_policy},
};

use super::{super::yaml::parse, *};

fn requires_fields<T: DeserializeOwned>(sample: &Value, role: FileRole, paths: &[&[&str]]) {
    for path in paths {
        let (field, parents) = path.split_last().unwrap();
        let mut missing = sample.clone();
        let parent = parents
            .iter()
            .fold(&mut missing, |value, key| value.get_mut(*key).unwrap());
        assert!(parent.as_mapping_mut().unwrap().remove(*field).is_some());
        assert!(
            matches!(
                parse::<T>(&yaml_serde::to_string(&missing).unwrap(), role),
                Err(Error::Yaml { .. })
            ),
            "missing {path:?}"
        );
    }
    assert!(parse::<T>("", role).is_err());
}

#[test]
fn requires_all_non_optional_config_fields() {
    requires_fields::<ConfigFile>(
        &sample_config(),
        FileRole::MainConfig,
        &[
            &["server"],
            &["server", "listen"],
            &["policy"],
            &["policy", "file"],
            &["logging"],
            &["logging", "error"],
            &["logging", "error", "level"],
            &["logging", "error", "format"],
            &["logging", "error", "filter_source"],
            &["logging", "access"],
            &["logging", "access", "enabled"],
            &["limits"],
            &["limits", "max_connections"],
            &["limits", "max_udp_associations"],
            &["limits", "max_http_streams_per_connection"],
            &["limits", "max_http_header_bytes"],
            &["optimize"],
            &["optimize", "io"],
            &["optimize", "io", "buffer_size"],
            &["optimize", "io", "rio", "queue_size"],
            &["optimize", "io", "rio", "max_buffers"],
            &["optimize", "io", "rio", "low_watermark"],
            &["optimize", "io", "rio", "depth"],
            &["optimize", "io", "rio", "batch_size"],
            &["optimize", "io", "rio", "completion_budget"],
        ],
    );
    let mut policy = sample_policy();
    policy["provider_auth"]["targets"] = yaml_serde::from_str("{}").unwrap();
    requires_fields::<PolicyFile>(
        &policy,
        FileRole::Policy,
        &[
            &["acl"],
            &["acl", "default"],
            &["udp"],
            &["udp", "enabled"],
            &["provider_auth", "targets"],
        ],
    );
}

#[test]
fn rejects_invalid_yaml_documents() {
    let sample = include_str!("../../../configs/config.yaml");
    assert!(parse::<ConfigFile>(sample, FileRole::MainConfig).is_ok());
    for invalid in ["server: [".to_owned(), format!("{sample}\n---\n{sample}")] {
        assert!(matches!(
            parse::<ConfigFile>(&invalid, FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
    assert!(matches!(
        parse::<Server>(
            "listen: '127.0.0.1:1080'\nlisten: '127.0.0.1:1081'",
            FileRole::MainConfig
        ),
        Err(Error::Yaml { .. })
    ));
    let sample = include_str!("../../../configs/policy.yaml");
    assert!(parse::<PolicyFile>(sample, FileRole::Policy).is_ok());
    for invalid in ["acl: [".to_owned(), format!("{sample}\n---\n{sample}")] {
        assert!(matches!(
            parse::<PolicyFile>(&invalid, FileRole::Policy),
            Err(Error::Yaml { .. })
        ));
    }
    assert!(matches!(
        parse::<Acl>("default: deny\ndefault: deny\nrules: []", FileRole::Policy),
        Err(Error::Yaml { .. })
    ));
}

#[test]
fn rejects_invalid_logging_values() {
    for field in ["level", "format", "filter_source"] {
        let mut sample = sample_config();
        sample["logging"]["error"][field] = "invalid".into();
        assert!(matches!(
            parse::<ConfigFile>(&yaml_serde::to_string(&sample).unwrap(), FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
    let mut sample = sample_config();
    sample["logging"]["access"]["enabled"] = "invalid".into();
    assert!(matches!(
        parse::<ConfigFile>(&yaml_serde::to_string(&sample).unwrap(), FileRole::MainConfig),
        Err(Error::Yaml { .. })
    ));
}

#[test]
fn rejects_invalid_optimization_values() {
    for invalid in [
        "io: {enabled: splice, buffer_size: 65536}",
        "io: {enabled: true, buffer_size: 65536}",
        "io: {enabled: false, buffer_size: 65536}",
        "io: {enabled: [splice, invalid], buffer_size: 65536}",
        "io: {buffer_size: invalid}",
        "io: {buffer_size: -1}",
        "io: {buffer_size: null}",
        "io: {buffer_size: 65536, rio: invalid}",
        "io: {buffer_size: 65536, unknown: 1}",
        "io: {buffer_size: 65536}\nunknown: false",
        "io: {enabled: [splice], enabled: [rio], buffer_size: 65536}",
    ] {
        assert!(matches!(
            parse::<Optimize>(invalid, FileRole::MainConfig),
            Err(Error::Yaml { .. })
        ));
    }
    for (field, value) in [
        ("queue_size", "invalid".into()),
        ("depth", (-1).into()),
        ("unknown", 1.into()),
    ] {
        let mut main = sample_config();
        main["optimize"]["io"]["rio"][field] = value;
        assert!(matches!(
            parse::<ConfigFile>(&yaml_serde::to_string(&main).unwrap(), FileRole::MainConfig),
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
