use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
};

use serde::Deserialize;

use crate::{
    acl::{AccessAction, AccessRule, HostRule},
    error::Result,
};

use super::{
    check_absolute_path,
    runtime::{CaConfig, Limits, LoggingConfig, RioConfig},
};

#[cfg(test)]
#[path = "../unit_tests/config/schema_tests.rs"]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigFile {
    pub(super) server: Server,
    pub(super) policy: FileReference,
    #[serde(default)]
    pub(super) provider_auth: ProviderTls,
    pub(super) secrets: Option<FileReference>,
    pub(super) logging: LoggingConfig,
    pub(super) limits: Limits,
    pub(super) optimize: Optimize,
}

impl ConfigFile {
    pub(super) fn check_paths(&self) -> Result<()> {
        check_absolute_path(&self.policy.file)?;
        if let Some(secrets) = &self.secrets {
            check_absolute_path(&secrets.file)?;
        }
        if let Some(ca) = &self.provider_auth.ca {
            check_absolute_path(&ca.cert_file)?;
            check_absolute_path(&ca.key_file)?;
        }
        if let Some(path) = &self.provider_auth.upstream_ca_file {
            check_absolute_path(path)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Server {
    pub(super) listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Optimize {
    pub(super) io: IoOptimize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IoOptimize {
    #[serde(default)]
    pub(super) enabled: HashSet<IoOptimization>,
    pub(super) buffer_size: u32,
    pub(super) rio: Option<RioConfig>,
}

#[derive(Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub(super) enum IoOptimization {
    Splice,
    Rio,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PolicyFile {
    pub(super) acl: Acl,
    pub(super) udp: Udp,
    #[serde(default)]
    pub(super) upstream: Upstream,
    #[serde(default)]
    pub(super) provider_auth: ProviderAuth,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Acl {
    pub(super) default: AccessAction,
    #[serde(default)]
    pub(super) rules: Vec<AclRule>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum AclRule {
    Domain { domain: String, action: AccessAction },
    Cidr { cidr: String, action: AccessAction },
}

impl AclRule {
    pub(super) fn compile(self) -> Result<AccessRule> {
        let (matcher, action) = match self {
            Self::Domain { domain, action } => (HostRule::domain(&domain)?, action),
            Self::Cidr { cidr, action } => (HostRule::cidr(&cidr)?, action),
        };
        Ok(AccessRule { matcher, action })
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum ExcludeRule {
    Domain { domain: String },
    Cidr { cidr: String },
}

impl ExcludeRule {
    pub(super) fn compile(self) -> Result<HostRule> {
        match self {
            Self::Domain { domain } => HostRule::domain(&domain),
            Self::Cidr { cidr } => HostRule::cidr(&cidr),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Udp {
    pub(super) enabled: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upstream {
    pub(super) socks: Option<String>,
    pub(super) auth: Option<String>,
    #[serde(default)]
    pub(super) exclude: Vec<ExcludeRule>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderTls {
    pub(super) h2: Option<bool>,
    pub(super) ca: Option<CaConfig>,
    pub(super) upstream_ca_file: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderAuth {
    pub(super) targets: HashMap<String, ProviderTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderTarget {
    pub(super) auth: ProviderAuthMethod,
    pub(super) mapping: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum ProviderAuthMethod {
    Bearer {},
    Header { header: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileReference {
    pub(super) file: PathBuf,
}
