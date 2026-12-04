use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

use serde::Deserialize;

use crate::{
    acl::{AccessAction, AccessRule, HostRule},
    error::{Error, Result},
};

use super::files::check_absolute_path;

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    pub error: ErrorLogConfig,
    pub request: RequestLogConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorLogConfig {
    pub level: LogLevel,
    pub format: LogFormat,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLogConfig {
    pub file: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Trace => Self::TRACE,
        }
    }
}

/// Limits must be positive before a runtime snapshot is created.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_connections: u32,
    pub max_udp_associations: u32,
    pub max_udp_peers_per_association: u32,
    pub max_http_streams_per_connection: u32,
    pub max_http_header_bytes: u32,
    pub handshake_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub udp_peer_idle_timeout_ms: u64,
    pub shutdown_grace_ms: u64,
}

impl Limits {
    pub(super) fn check(&self) -> Result<()> {
        let counts = [
            self.max_connections,
            self.max_udp_associations,
            self.max_udp_peers_per_association,
            self.max_http_streams_per_connection,
        ];
        let timeouts = [
            self.handshake_timeout_ms,
            self.connect_timeout_ms,
            self.idle_timeout_ms,
            self.udp_peer_idle_timeout_ms,
            self.shutdown_grace_ms,
        ];
        if counts.contains(&0) || self.max_http_header_bytes == 0 || timeouts.contains(&0) {
            return Err(Error::Config("limits must be positive"));
        }
        Ok(())
    }
}
