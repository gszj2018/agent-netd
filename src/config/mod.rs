//! Compile validated configuration into an immutable, shareable snapshot.

use std::{collections::HashMap, path::Path, sync::Arc};

use crate::{
    acl::{AccessPolicy, HostRules},
    destination::{Destination, DomainName},
    error::{Error, FileRole, Result},
    provider_auth::{self, ca},
};

use self::{
    files::mode::Protection,
    runtime::{
        ProviderAuth, ProviderAuthConfig, ProviderTarget, ProviderTlsConfig, ProviderTlsResources, RuntimeConfig,
        StaticConfig, UpstreamConfig,
    },
    schema::{ConfigFile, PolicyFile},
    secrets::{ApiKey, Credentials},
    yaml::{parse, parse_credentials},
};

mod files;
pub(crate) mod platform;
pub(crate) mod reload;
pub mod runtime;
mod schema;
pub mod secrets;
mod validation;
mod yaml;

#[cfg(test)]
#[path = "../unit_tests/config/mod_tests.rs"]
mod tests;

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

fn check_absolute_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Config("path must be absolute"));
    }
    Ok(())
}

/// A configuration candidate awaiting stage-specific resource checks.
#[derive(Debug)]
pub struct ConfigCandidate {
    config: RuntimeConfig,
}

impl ConfigCandidate {
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    /// Require the TLS resources needed by the policy before sharing a runnable snapshot.
    pub fn into_config(self) -> Result<Arc<RuntimeConfig>> {
        if self.config.provider_auth.has_targets() && self.config.static_config.provider_tls.resources.is_none() {
            return Err(Error::Config(
                "provider credential injection requires an existing CA; run agent-netd ca --config PATH first",
            ));
        }
        Ok(Arc::new(self.config))
    }

    pub(crate) fn check_ca_creation(&self) -> Result<()> {
        let Some(ca) = &self.config.static_config.provider_tls.ca else {
            return Err(Error::Config("ca requires provider_auth.ca"));
        };
        files::check_ca_outputs(&ca.cert_file, &ca.key_file)
    }

    pub(crate) fn create_ca(&self) -> Result<()> {
        self.check_ca_creation()?;
        let paths = self.config.static_config.provider_tls.ca.as_ref().unwrap();
        let (certificate, key) = ca::generate()?;
        // The exclusive private-key creation is the initialization lock. Only
        // after writing the key successfully may the certificate be overwritten.
        files::write_ca_output(&paths.key_file, key.as_bytes(), Protection::Private, false)?;
        files::write_ca_output(&paths.cert_file, certificate.as_bytes(), Protection::Trusted, true)
    }
}

/// Load a configuration candidate and static TLS resources without writing files.
pub fn load_config(path: &Path) -> Result<ConfigCandidate> {
    let mut main = files::open_main(path)?;
    let raw: ConfigFile = parse(&files::read_text(&mut main, MAX_CONFIG_BYTES)?, FileRole::MainConfig)?;
    raw.check_paths()?;
    let (policy, credentials) = read_policy_files(&raw.policy.file, raw.secrets.as_ref().map(|r| r.file.as_path()))?;
    let mut static_config = build_static_config(raw)?;
    static_config.provider_tls.resources = load_provider_tls(&static_config.provider_tls)?;
    build_candidate(Arc::new(static_config), policy, credentials, 1)
}

fn load_provider_tls(tls: &ProviderTlsConfig) -> Result<Option<ProviderTlsResources>> {
    let authority = if let Some(paths) = &tls.ca {
        let cert = files::open_optional(FileRole::CaCertificate, &paths.cert_file, Protection::Trusted)?;
        let key = files::open_optional(FileRole::CaPrivateKey, &paths.key_file, Protection::Private)?;
        match (cert, key) {
            (None, None) => None,
            (Some(mut cert), Some(mut key)) => {
                let cert = files::read_text(&mut cert, MAX_CONFIG_BYTES)?;
                let key = files::read_sensitive_text(&mut key, MAX_CONFIG_BYTES)?;
                Some(ca::Authority::load(cert.as_bytes(), key.as_bytes(), tls.h2)?)
            }
            _ => return Err(Error::Config("incomplete CA certificate/key pair")),
        }
    } else {
        None
    };
    let roots = match &tls.upstream_ca_file {
        Some(path) => {
            let mut file = files::open_required(FileRole::UpstreamCa, path, Protection::Trusted)?;
            ca::certificates(files::read_text(&mut file, MAX_CONFIG_BYTES)?.as_bytes())?
        }
        None if authority.is_none() => return Ok(None),
        None => Vec::new(),
    };
    // Validate explicit trust material even without a signing CA.
    let upstream_client = provider_auth::upstream_config(roots)?;
    Ok(authority.map(|authority| ProviderTlsResources {
        authority,
        upstream_client,
    }))
}

fn read_policy_files(policy_path: &Path, secrets_path: Option<&Path>) -> Result<(PolicyFile, Credentials)> {
    let mut policy_file = files::open_required(FileRole::Policy, policy_path, Protection::Trusted)?;
    let policy = parse(&files::read_text(&mut policy_file, MAX_CONFIG_BYTES)?, FileRole::Policy)?;
    let credentials = if let Some(path) = secrets_path {
        let mut file = files::open_required(FileRole::Credentials, path, Protection::Private)?;
        parse_credentials(&files::read_sensitive_text(&mut file, MAX_CONFIG_BYTES)?)?
    } else {
        Credentials::empty()
    };
    credentials.validate()?;
    Ok((policy, credentials))
}

fn prepare_reload(current: &RuntimeConfig) -> Result<Arc<RuntimeConfig>> {
    let generation = current
        .generation
        .checked_add(1)
        .ok_or(Error::Config("configuration generation exhausted"))?;
    let static_config = current.static_config.clone();
    let (policy, credentials) = read_policy_files(&static_config.policy_file, static_config.secrets_file.as_deref())?;
    build_candidate(static_config, policy, credentials, generation)?.into_config()
}

fn resolve_provider_target(
    target: schema::ProviderTarget,
    keys: &HashMap<String, Arc<ApiKey>>,
) -> Result<ProviderTarget> {
    let auth = match target.auth {
        schema::ProviderAuthMethod::Bearer {} => ProviderAuth::Bearer,
        schema::ProviderAuthMethod::Header { header } => {
            let header = validation::header_name(&header).ok_or(Error::Config("invalid API key header name"))?;
            if validation::forbidden_header(header.as_str()) {
                return Err(Error::Config("reserved API key header name"));
            }
            ProviderAuth::Header { header }
        }
    };
    let mapping = target
        .mapping
        .into_iter()
        .map(|(placeholder, name)| {
            if !validation::valid_header_value(&placeholder) {
                return Err(Error::Config("invalid provider credential placeholder"));
            }
            let key = keys
                .get(&name)
                .cloned()
                .ok_or(Error::Config("unknown API key reference"))?;
            Ok((placeholder, key))
        })
        .collect::<Result<_>>()?;
    Ok(ProviderTarget { auth, mapping })
}

fn build_static_config(raw: ConfigFile) -> Result<StaticConfig> {
    if raw.server.listen.port() == 0 {
        return Err(Error::Config("server.listen port must be nonzero"));
    }
    raw.limits.check()?;
    let optimize = platform::compile_optimization(raw.optimize, raw.limits.max_connections)?;
    Ok(StaticConfig {
        listen: raw.server.listen,
        policy_file: raw.policy.file,
        secrets_file: raw.secrets.map(|reference| reference.file),
        provider_tls: ProviderTlsConfig {
            h2: raw.provider_auth.h2.unwrap_or(false),
            ca: raw.provider_auth.ca,
            upstream_ca_file: raw.provider_auth.upstream_ca_file,
            resources: None,
        },
        logging: raw.logging,
        limits: raw.limits,
        optimize,
    })
}

fn build_candidate(
    static_config: Arc<StaticConfig>,
    policy: PolicyFile,
    mut credentials: Credentials,
    generation: u64,
) -> Result<ConfigCandidate> {
    if static_config.provider_tls.ca.is_none() && !policy.provider_auth.targets.is_empty() {
        return Err(Error::Config(
            "provider_auth.ca is required for provider credential injection",
        ));
    }
    let acl = AccessPolicy::new(
        policy.acl.default,
        policy
            .acl
            .rules
            .into_iter()
            .map(schema::AclRule::compile)
            .collect::<Result<_>>()?,
    );
    let upstream = if let Some(proxy) = policy.upstream {
        let socks = Destination::parse_endpoint(&proxy.socks)?;
        let auth = if let Some(name) = proxy.auth {
            let auth = credentials
                .upstream_auths
                .remove(&name)
                .ok_or(Error::Config("unknown upstream auth reference"))?;
            Some(Arc::new(auth))
        } else {
            None
        };
        let rules = proxy
            .exclude
            .into_iter()
            .map(schema::ExcludeRule::compile)
            .collect::<Result<_>>()?;
        Some(UpstreamConfig {
            socks,
            auth,
            exclude: HostRules::new(rules),
        })
    } else {
        None
    };
    let keys: HashMap<_, _> = credentials
        .api_keys
        .into_iter()
        .map(|(name, key)| (name, Arc::new(key)))
        .collect();
    let mut targets = HashMap::new();
    for (domain, target) in policy.provider_auth.targets {
        let domain = DomainName::parse(&domain)?;
        let target = resolve_provider_target(target, &keys)?;
        if targets.insert(domain, Arc::new(target)).is_some() {
            return Err(Error::Config("duplicate provider target domain"));
        }
    }
    let config = RuntimeConfig {
        generation,
        static_config,
        acl,
        udp_enabled: policy.udp.enabled,
        upstream,
        provider_auth: ProviderAuthConfig { targets },
    };
    Ok(ConfigCandidate { config })
}
