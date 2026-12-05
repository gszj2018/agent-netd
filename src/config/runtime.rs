//! Shared runtime configuration models.

use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc};

use serde::Deserialize;

use crate::{
    acl::{AccessPolicy, HostRules},
    destination::{Destination, DomainName},
    error::{Error, Result},
};

use super::secrets::{ApiKey, UpstreamAuth};

#[derive(Debug)]
pub struct RuntimeConfig {
    pub generation: u64,
    pub config_path: PathBuf,
    pub listen: SocketAddr,
    pub acl: AccessPolicy,
    pub udp_enabled: bool,
    pub upstream: UpstreamConfig,
    pub provider_auth: ProviderAuthConfig,
    pub logging: LoggingConfig,
    pub limits: Limits,
}

#[derive(Debug)]
pub struct UpstreamConfig {
    pub socks: Option<Destination>,
    pub auth: Option<Arc<UpstreamAuth>>,
    pub exclude: HostRules,
}

#[derive(Debug)]
pub struct ProviderAuthConfig {
    pub ca: Option<CaConfig>,
    pub upstream_ca_file: Option<PathBuf>,
    pub(super) targets: HashMap<DomainName, ProviderTarget>,
    pub ca_status: CaStatus,
}

impl ProviderAuthConfig {
    pub fn has_targets(&self) -> bool {
        !self.targets.is_empty()
    }

    pub fn target(&self, domain: &DomainName) -> Option<&ProviderTarget> {
        self.targets.get(domain)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaStatus {
    Absent,
    PresentUnverified,
}

#[derive(Debug)]
pub struct ProviderTarget {
    pub(super) auth: ProviderAuth,
    pub(super) mapping: HashMap<String, Arc<ApiKey>>,
}

impl ProviderTarget {
    pub fn auth(&self) -> &ProviderAuth {
        &self.auth
    }

    pub fn api_key(&self, placeholder: &str) -> Option<&ApiKey> {
        self.mapping.get(placeholder).map(Arc::as_ref)
    }
}

#[derive(Debug)]
pub enum ProviderAuth {
    Bearer,
    Header { header: String },
}

impl ProviderAuth {
    pub fn header_name(&self) -> &str {
        match self {
            Self::Bearer => "authorization",
            Self::Header { header } => header,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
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
