use std::path::Path;

use yaml_serde::Value;

pub(crate) fn sample_config(policy_file: &Path) -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    // Never inherit deployment keys, trust anchors or credential paths.
    let fields = config.as_mapping_mut().unwrap();
    fields.remove("secrets");
    fields.remove("provider_auth");
    config["policy"]["file"] = path_value(policy_file);
    config["logging"]["access"]["enabled"] = true.into();
    config["logging"]["error"] = yaml_serde::from_str("{level: info, format: text, filter_source: true}").unwrap();
    config["limits"]["max_connections"] = 8.into();
    config["limits"]["max_udp_associations"] = 2.into();
    config["limits"]["max_http_streams_per_connection"] = 8.into();
    config["limits"]["max_http_header_bytes"] = 65_536.into();
    // Exercise both platform backends independently of the deployment example.
    set_io_optimizations(&mut config, true);
    let io = &mut config["optimize"]["io"];
    io["buffer_size"] = 262_144.into();
    io["rio"] = yaml_serde::from_str(
        "{queue_size: 10000, max_buffers: 512, low_watermark: 128, depth: 32, batch_size: 64, completion_budget: 256}",
    )
    .unwrap();
    config
}

pub(crate) fn set_io_optimizations(config: &mut Value, enabled: bool) {
    config["optimize"]["io"]["enabled"] = Value::Sequence(if enabled {
        vec!["splice".into(), "rio".into()]
    } else {
        Vec::new()
    });
}

pub(crate) fn sample_policy() -> Value {
    let mut policy: Value = yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap();
    let fields = policy.as_mapping_mut().unwrap();
    fields.remove("upstream");
    fields.remove("provider_auth");
    policy["acl"] = yaml_serde::from_str("{default: deny}").unwrap();
    policy["udp"]["enabled"] = false.into();
    policy
}

pub(crate) fn path_value(path: &Path) -> Value {
    path.to_str().unwrap().into()
}

pub(crate) fn yaml_text(value: &Value) -> String {
    yaml_serde::to_string(value).unwrap()
}
