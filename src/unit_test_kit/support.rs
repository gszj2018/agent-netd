use yaml_serde::Value;

pub(crate) fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

pub(crate) fn sample_config() -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    config["policy"]["file"] = format!("{}/policy.yaml", config_root()).into();
    config["logging"]["request"]["file"] = format!("{}/requests.jsonl", config_root()).into();
    config
}

pub(crate) fn sample_policy() -> Value {
    yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap()
}
