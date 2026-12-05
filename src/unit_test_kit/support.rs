pub(crate) fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

pub(crate) fn sample_config() -> String {
    include_str!("../../configs/config.yaml").replace("/var/log/agent-netd", config_root())
}
