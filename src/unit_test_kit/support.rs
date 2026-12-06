pub(crate) fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

pub(crate) fn sample_config() -> String {
    include_str!("../../configs/config.yaml")
        .replace("/var/log/agent-netd", config_root())
        .replace("/etc/agent-netd", config_root())
}

pub(crate) fn sample_policy() -> String {
    include_str!("../../configs/policy.yaml").to_owned()
}
