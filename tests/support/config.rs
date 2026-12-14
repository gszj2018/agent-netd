use std::path::Path;

use yaml_serde::Value;

pub(crate) fn sample_config(policy_file: &Path) -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    config["policy"]["file"] = path_value(policy_file);
    config["optimize"]["io"]["rio"]["queue_size"] = 10_000.into();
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
