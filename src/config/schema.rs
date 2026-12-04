use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

use serde::Deserialize;

use crate::{AccessAction, AccessRule, Error, HostRule, Result};

use super::files::check_absolute_path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigFile {
    pub server: Server,
    pub acl: Acl,
    pub udp: Udp,
    pub upstream: Upstream,
    pub provider_auth: ProviderAuth,
    pub secrets: Option<SecretFile>,
    pub logging: LoggingConfig,
    pub limits: Limits,
}

impl ConfigFile {
    pub(super) fn check_paths(&self) -> Result<()> {
        check_absolute_path(&self.logging.request.file)?;
        if let Some(secrets) = &self.secrets {
            check_absolute_path(&secrets.file)?;
        }
        match (&self.provider_auth.ca_cert_file, &self.provider_auth.ca_key_file) {
            (Some(cert), Some(key)) => {
                check_absolute_path(cert)?;
                check_absolute_path(key)?;
            }
            (None, None) if self.provider_auth.targets.is_empty() => (),
            _ => {
                return Err(Error::Config(
                    "provider_auth.ca_cert_file and provider_auth.ca_key_file must be configured together for provider credential injection",
                ));
            }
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
    pub listen: SocketAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Acl {
    pub default: AccessAction,
    pub rules: Vec<AclRule>,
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
    pub enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Upstream {
    pub socks: Option<String>,
    pub auth: Option<String>,
    pub exclude: Vec<ExcludeRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderAuth {
    pub ca_cert_file: Option<PathBuf>,
    pub ca_key_file: Option<PathBuf>,
    pub upstream_ca_file: Option<PathBuf>,
    pub targets: HashMap<String, ProviderTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderTarget {
    pub port: Option<u16>,
    pub name: String,
    pub placeholder: String,
    pub auth: ProviderAuthMethod,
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
    pub file: PathBuf,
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

/// Limits are finite and bounded before a runtime snapshot is created.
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
    pub(super) fn check(&self) -> crate::Result<()> {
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
        if counts.iter().any(|n| !(1..=65536).contains(n))
            || !(1..=1_048_576).contains(&self.max_http_header_bytes)
            || timeouts.iter().any(|n| !(1..=86_400_000).contains(n))
        {
            return Err(crate::Error::Config(
                "limits must be positive and within supported bounds",
            ));
        }
        Ok(())
    }
}
