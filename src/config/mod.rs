//! Compile validated configuration into an immutable, shareable snapshot.

use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroU16,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{AccessPolicy, Destination, DomainName, Error, FileRole, Host, HostRules, Result};

pub use files::OpenedFile;
pub use schema::{ErrorLogConfig, Limits, LogFormat, LogLevel, LoggingConfig, RequestLogConfig};
pub use secrets::{ApiKey, SecretValue, UpstreamAuth};

use self::{files::Protection, schema::ConfigFile, secrets::Credentials, yaml::parse};

pub(crate) mod files;
mod schema;
mod secrets;
mod yaml;

#[cfg(test)]
#[path = "../unit_tests/config/mod_tests.rs"]
mod tests;

const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_RULES: usize = 4096;
const MAX_TARGETS: usize = 256;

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
    pub ca_cert_file: Option<PathBuf>,
    pub ca_key_file: Option<PathBuf>,
    pub upstream_ca_file: Option<PathBuf>,
    pub targets: HashMap<DomainName, ProviderTarget>,
    pub ca: CaStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaStatus {
    Absent,
    PresentUnverified,
}

#[derive(Debug)]
pub struct ProviderTarget {
    pub port: NonZeroU16,
    pub auth: ProviderAuth,
    pub placeholder: SecretValue,
}

impl ProviderTarget {
    fn resolve(target: schema::ProviderTarget, keys: &HashMap<String, Arc<ApiKey>>) -> Result<Self> {
        let key = keys
            .get(&target.name)
            .cloned()
            .ok_or(Error::Config("unknown API key reference"))?;
        let auth = match target.auth {
            schema::ProviderAuthMethod::Bearer {} => ProviderAuth::Bearer { key },
            schema::ProviderAuthMethod::Header { mut header } => {
                if !secrets::valid_header_name(&header) {
                    return Err(Error::Config("invalid API key header name"));
                }
                header.make_ascii_lowercase();
                if secrets::forbidden_header(&header) {
                    return Err(Error::Config("reserved API key header name"));
                }
                ProviderAuth::Header { header, key }
            }
        };
        let port = NonZeroU16::new(target.port.unwrap_or(443)).ok_or(Error::Port)?;
        if !secrets::valid_header_value(&target.placeholder) {
            return Err(Error::Config("invalid provider credential placeholder"));
        }
        Ok(Self {
            port,
            auth,
            placeholder: SecretValue::from_string(target.placeholder),
        })
    }
}

#[derive(Debug)]
pub enum ProviderAuth {
    Bearer { key: Arc<ApiKey> },
    Header { header: String, key: Arc<ApiKey> },
}

impl ProviderAuth {
    pub fn header_name(&self) -> &str {
        match self {
            Self::Bearer { .. } => "authorization",
            Self::Header { header, .. } => header,
        }
    }

    pub fn value(&self) -> &SecretValue {
        match self {
            Self::Bearer { key } | Self::Header { key, .. } => key.value(),
        }
    }
}

impl RuntimeConfig {
    pub(crate) fn check_ca_required(&self) -> Result<()> {
        if !self.provider_auth.targets.is_empty() && self.provider_auth.ca == CaStatus::Absent {
            return Err(Error::Config(
                "provider credential injection requires an existing CA; run agent-netd ca --config PATH first",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_ca_creation(&self) -> Result<()> {
        let (Some(cert), Some(key)) = (&self.provider_auth.ca_cert_file, &self.provider_auth.ca_key_file) else {
            return Err(Error::Config(
                "ca requires provider_auth.ca_cert_file and provider_auth.ca_key_file",
            ));
        };
        files::check_ca_outputs(cert, key)
    }

    /// Stage one can validate paths and policy, but cannot validate TLS material.
    pub(crate) fn check_stage_support(&self) -> Result<()> {
        self.check_ca_required()?;
        if !self.provider_auth.targets.is_empty()
            || self.provider_auth.upstream_ca_file.is_some()
            || self.provider_auth.ca == CaStatus::PresentUnverified
        {
            return Err(Error::Unsupported("CA and TLS configuration checks"));
        }
        Ok(())
    }
}

/// A configuration candidate holding its input handles until log preparation completes.
#[derive(Debug)]
pub struct ConfigCandidate {
    config: Arc<RuntimeConfig>,
    inputs: Vec<OpenedFile>,
}

impl ConfigCandidate {
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Inspect an existing request log read-only, without creating it.
    pub fn check_existing_log(&self) -> Result<()> {
        files::check_existing_log(&self.config.logging.request.file, &self.inputs)
    }

    /// Prepare the request log without truncating it or writing any records.
    /// Input handles remain open throughout the identity check.
    pub fn open_request_log(self) -> Result<(Arc<RuntimeConfig>, OpenedFile)> {
        let log = files::open_request_log(&self.config.logging.request.file, &self.inputs)?;
        Ok((self.config, log))
    }
}

/// Load a configuration candidate without opening the request log or writing files.
/// TLS checks are deferred.
pub fn load_config(path: &Path) -> Result<ConfigCandidate> {
    let mut main = files::open_main(path)?;
    let raw: ConfigFile = parse(&files::read_text(&mut main, MAX_CONFIG_BYTES)?, FileRole::MainConfig)?;
    raw.check_paths()?;
    let mut inputs = vec![main];

    let credentials = if let Some(reference) = raw.secrets.as_ref() {
        let mut file = files::open_required(FileRole::Credentials, &reference.file, Protection::Private)?;
        let value: Credentials = parse(&files::read_text(&mut file, MAX_CONFIG_BYTES)?, FileRole::Credentials)?;
        inputs.push(file);
        value
    } else {
        Credentials::empty()
    };
    credentials.validate()?;
    if let Some(ca_file) = &raw.provider_auth.upstream_ca_file {
        inputs.push(files::open_required(
            FileRole::UpstreamCa,
            ca_file,
            Protection::Trusted,
        )?);
    }
    let ca =
        if let (Some(cert_path), Some(key_path)) = (&raw.provider_auth.ca_cert_file, &raw.provider_auth.ca_key_file) {
            let cert = files::open_optional(FileRole::CaCertificate, cert_path, Protection::Trusted)?;
            let key = files::open_optional(FileRole::CaPrivateKey, key_path, Protection::Private)?;
            match (cert, key) {
                (None, None) => CaStatus::Absent,
                (Some(cert), Some(key)) => {
                    inputs.extend([cert, key]);
                    CaStatus::PresentUnverified
                }
                _ => return Err(Error::Config("incomplete CA certificate/key pair")),
            }
        } else {
            CaStatus::Absent
        };
    let config = build_runtime_config(raw, credentials, path.to_path_buf(), ca)?;
    Ok(ConfigCandidate { config, inputs })
}

fn build_runtime_config(
    raw: ConfigFile,
    credentials: Credentials,
    config_path: PathBuf,
    ca: CaStatus,
) -> Result<Arc<RuntimeConfig>> {
    if raw.server.listen.port() == 0 {
        return Err(Error::Config("server.listen port must be nonzero"));
    }
    raw.limits.check()?;
    if raw.acl.rules.len() + raw.upstream.exclude.len() > MAX_RULES {
        return Err(Error::Config("too many ACL or exclusion rules"));
    }
    if raw.provider_auth.targets.len() > MAX_TARGETS {
        return Err(Error::Config("too many provider credential injection targets"));
    }
    let acl = AccessPolicy {
        default: raw.acl.default,
        rules: raw
            .acl
            .rules
            .into_iter()
            .map(schema::AclRule::compile)
            .collect::<Result<_>>()?,
    };
    let socks = raw
        .upstream
        .socks
        .as_deref()
        .map(Destination::parse_endpoint)
        .transpose()?;
    if let Some(endpoint) = &socks
        && obvious_self_loop(raw.server.listen, endpoint)
    {
        return Err(Error::Config("upstream points to the SOCKS5 listener"));
    }
    let mut auths: HashMap<_, _> = credentials
        .upstream_auths
        .into_iter()
        .map(|(name, auth)| (name, Arc::new(auth)))
        .collect();
    let auth = raw
        .upstream
        .auth
        .as_ref()
        .map(|name| {
            auths
                .remove(name)
                .ok_or(Error::Config("unknown upstream auth reference"))
        })
        .transpose()?;
    let upstream = UpstreamConfig {
        socks,
        auth,
        exclude: HostRules::new(
            raw.upstream
                .exclude
                .into_iter()
                .map(schema::ExcludeRule::compile)
                .collect::<Result<_>>()?,
        ),
    };
    let keys: HashMap<_, _> = credentials
        .api_keys
        .into_iter()
        .map(|(name, key)| (name, Arc::new(key)))
        .collect();
    let mut targets = HashMap::new();
    for (domain, target) in raw.provider_auth.targets {
        let domain = DomainName::parse(&domain)?;
        let target = ProviderTarget::resolve(target, &keys)?;
        if targets.insert(domain, target).is_some() {
            return Err(Error::Config("duplicate provider target domain"));
        }
    }
    Ok(Arc::new(RuntimeConfig {
        generation: 1,
        config_path,
        listen: raw.server.listen,
        acl,
        udp_enabled: raw.udp.enabled,
        upstream,
        provider_auth: ProviderAuthConfig {
            ca_cert_file: raw.provider_auth.ca_cert_file,
            ca_key_file: raw.provider_auth.ca_key_file,
            upstream_ca_file: raw.provider_auth.upstream_ca_file,
            targets,
            ca,
        },
        logging: raw.logging,
        limits: raw.limits,
    }))
}

fn obvious_self_loop(listen: SocketAddr, upstream: &Destination) -> bool {
    if listen.port() != upstream.port.get() {
        return false;
    }
    match &upstream.host {
        Host::Ip(ip) => {
            // Canonicalization here is only for obvious listener conflicts, not ACLs.
            let ip = ip.to_canonical();
            let bound = listen.ip().to_canonical();
            ip == bound || (bound.is_unspecified() && ip.is_loopback() && (bound.is_ipv6() || ip.is_ipv4()))
        }
        Host::Domain(name) => {
            name.as_str() == "localhost" && (listen.ip().is_loopback() || listen.ip().is_unspecified())
        }
    }
}
