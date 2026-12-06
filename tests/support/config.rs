use std::path::Path;

use yaml_serde::Value;

pub(crate) fn sample_config(policy_file: &Path, request_log: &Path) -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    config["policy"]["file"] = path_value(policy_file);
    config["logging"]["request"]["file"] = path_value(request_log);
    config
}

pub(crate) fn sample_policy() -> Value {
    yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap()
}

pub(crate) fn path_value(path: &Path) -> Value {
    path.to_str().unwrap().into()
}

pub(crate) fn yaml_text(value: &Value) -> String {
    yaml_serde::to_string(value).unwrap()
}
