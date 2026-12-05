use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

use serde::Deserialize;

use crate::{
    acl::{AccessAction, AccessRule, HostRule},
    error::{Error, Result},
};

use super::{
    check_absolute_path,
    runtime::{CaConfig, Limits, LoggingConfig},
    secrets::{ApiKey, UpstreamAuth},
    validation::{valid_header_value, valid_reference},
};

#[cfg(test)]
#[path = "../unit_tests/config/schema_tests.rs"]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigFile {
    pub(super) server: Server,
    pub(super) acl: Acl,
    pub(super) udp: Udp,
    pub(super) upstream: Upstream,
    pub(super) provider_auth: ProviderAuth,
    pub(super) secrets: Option<SecretFile>,
    pub(super) logging: LoggingConfig,
    pub(super) limits: Limits,
}

impl ConfigFile {
    pub(super) fn check_paths(&self) -> Result<()> {
        check_absolute_path(&self.logging.request.file)?;
        if let Some(secrets) = &self.secrets {
            check_absolute_path(&secrets.file)?;
        }
        if let Some(ca) = &self.provider_auth.ca {
            check_absolute_path(&ca.cert_file)?;
            check_absolute_path(&ca.key_file)?;
        } else if !self.provider_auth.targets.is_empty() {
            return Err(Error::Config(
                "provider_auth.ca is required for provider credential injection",
            ));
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
pub(super) struct Acl {
    pub(super) default: AccessAction,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upstream {
    pub(super) socks: Option<String>,
    pub(super) auth: Option<String>,
    pub(super) exclude: Vec<ExcludeRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderAuth {
    pub(super) ca: Option<CaConfig>,
    pub(super) upstream_ca_file: Option<PathBuf>,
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
pub(super) struct SecretFile {
    pub(super) file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    pub(super) api_keys: HashMap<String, ApiKey>,
    pub(super) upstream_auths: HashMap<String, UpstreamAuth>,
}

impl Credentials {
    pub(super) fn empty() -> Self {
        Self {
            api_keys: HashMap::new(),
            upstream_auths: HashMap::new(),
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        for (name, key) in &self.api_keys {
            if !valid_reference(name) {
                return Err(Error::Config("invalid credential name"));
            }
            if !valid_header_value(key.value().expose_secret()) {
                return Err(Error::Config("invalid API key value"));
            }
        }
        for (name, auth) in &self.upstream_auths {
            if !valid_reference(name)
                || !(1..=255).contains(&auth.username.len())
                || !(1..=255).contains(&auth.password.expose_secret().len())
            {
                return Err(Error::Config("invalid upstream auth"));
            }
        }
        Ok(())
    }
}
