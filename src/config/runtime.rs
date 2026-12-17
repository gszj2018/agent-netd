//! Shared runtime configuration models.

use std::{collections::HashMap, net::SocketAddr, path::PathBuf, sync::Arc};

use serde::Deserialize;

use crate::{
    acl::{AccessPolicy, HostRules},
    destination::{Destination, DomainName},
    error::{Error, Result},
    provider_auth::ca::Authority,
};

use super::{
    platform,
    secrets::{ApiKey, UpstreamAuth},
};

#[derive(Debug)]
pub struct RuntimeConfig {
    pub generation: u64,
    pub static_config: Arc<StaticConfig>,
    pub acl: AccessPolicy,
    pub udp_enabled: bool,
    pub upstream: UpstreamConfig,
    pub provider_auth: ProviderAuthConfig,
}

#[derive(Debug)]
pub struct StaticConfig {
    pub listen: SocketAddr,
    pub policy_file: PathBuf,
    pub secrets_file: Option<PathBuf>,
    pub provider_tls: ProviderTlsConfig,
    pub logging: LoggingConfig,
    pub limits: Limits,
    pub optimize: OptimizeConfig,
}

#[derive(Debug)]
pub struct UpstreamConfig {
    pub socks: Option<Destination>,
    pub auth: Option<Arc<UpstreamAuth>>,
    pub exclude: HostRules,
}

#[derive(Debug)]
pub struct ProviderTlsConfig {
    pub h2: bool,
    pub ca: Option<CaConfig>,
    pub upstream_ca_file: Option<PathBuf>,
    pub authority: Option<Authority>,
    pub upstream_client: Option<Arc<rustls::ClientConfig>>,
}

#[derive(Debug)]
pub struct ProviderAuthConfig {
    pub(super) targets: HashMap<DomainName, ProviderTarget>,
}

impl ProviderAuthConfig {
    pub fn has_targets(&self) -> bool {
        !self.targets.is_empty()
    }

    pub fn target(&self, domain: &DomainName) -> Option<&ProviderTarget> {
        self.targets.get(domain)
    }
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
    pub access: AccessLogConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorLogConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    pub filter_source: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLogConfig {
    pub enabled: bool,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizeConfig {
    pub io: IoOptimizeConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoOptimizeConfig {
    pub enabled: bool,
    pub buffer_size: u32,
    pub rio: Option<RioConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RioConfig {
    pub queue_size: u32,
    pub max_buffers: u32,
    pub low_watermark: u32,
    pub depth: u32,
    pub batch_size: u32,
    pub completion_budget: u32,
}

impl OptimizeConfig {
    pub(super) fn check(&self, max_connections: u32) -> Result<()> {
        platform::check_io_optimization(&self.io, max_connections)
    }
}

/// Limits must be positive before a runtime snapshot is created.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_connections: u32,
    pub max_udp_associations: u32,
    pub max_http_streams_per_connection: u32,
    pub max_http_header_bytes: u32,
}

impl Limits {
    pub(super) fn check(&self) -> Result<()> {
        let counts = [
            self.max_connections,
            self.max_udp_associations,
            self.max_http_streams_per_connection,
        ];
        if counts.contains(&0) || self.max_http_header_bytes == 0 {
            return Err(Error::Config("limits must be positive"));
        }
        if self.max_udp_associations as usize > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(Error::Config("UDP association limit exceeds semaphore capacity"));
        }
        if self.max_http_streams_per_connection as usize > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(Error::Config("HTTP concurrency limit exceeds semaphore capacity"));
        }
        Ok(())
    }
}
