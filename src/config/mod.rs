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
        ProviderAuth, ProviderAuthConfig, ProviderTarget, ProviderTlsConfig, RuntimeConfig, StaticConfig,
        UpstreamConfig,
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
    config: Arc<RuntimeConfig>,
}

impl ConfigCandidate {
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    pub fn into_config(self) -> Arc<RuntimeConfig> {
        self.config
    }

    pub(crate) fn check_ca_required(&self) -> Result<()> {
        check_ca_required(&self.config)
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
    let authority = if let Some(paths) = &raw.provider_auth.ca {
        let cert = files::open_optional(FileRole::CaCertificate, &paths.cert_file, Protection::Trusted)?;
        let key = files::open_optional(FileRole::CaPrivateKey, &paths.key_file, Protection::Private)?;
        match (cert, key) {
            (None, None) => None,
            (Some(mut cert), Some(mut key)) => {
                let cert = files::read_text(&mut cert, MAX_CONFIG_BYTES)?;
                let key = files::read_sensitive_text(&mut key, MAX_CONFIG_BYTES)?;
                Some(ca::Authority::load(cert.as_bytes(), key.as_bytes())?)
            }
            _ => return Err(Error::Config("incomplete CA certificate/key pair")),
        }
    } else {
        None
    };
    let upstream_client = if authority.is_some() || raw.provider_auth.upstream_ca_file.is_some() {
        let roots = if let Some(path) = &raw.provider_auth.upstream_ca_file {
            let mut file = files::open_required(FileRole::UpstreamCa, path, Protection::Trusted)?;
            ca::certificates(files::read_text(&mut file, MAX_CONFIG_BYTES)?.as_bytes())?
        } else {
            Vec::new()
        };
        Some(provider_auth::upstream_config(roots)?)
    } else {
        None
    };
    let static_config = build_static_config(raw, authority, upstream_client)?;
    let config = build_runtime_config(static_config, policy, credentials, 1)?;
    Ok(ConfigCandidate { config })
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

fn check_ca_required(config: &RuntimeConfig) -> Result<()> {
    if config.provider_auth.has_targets() && config.static_config.provider_tls.authority.is_none() {
        return Err(Error::Config(
            "provider credential injection requires an existing CA; run agent-netd ca --config PATH first",
        ));
    }
    Ok(())
}

fn prepare_reload(current: &RuntimeConfig) -> Result<Arc<RuntimeConfig>> {
    let generation = current
        .generation
        .checked_add(1)
        .ok_or(Error::Config("configuration generation exhausted"))?;
    let static_config = current.static_config.clone();
    let (policy, credentials) = read_policy_files(&static_config.policy_file, static_config.secrets_file.as_deref())?;
    let candidate = build_runtime_config(static_config, policy, credentials, generation)?;
    check_ca_required(&candidate)?;
    Ok(candidate)
}

fn resolve_provider_target(
    target: schema::ProviderTarget,
    keys: &HashMap<String, Arc<ApiKey>>,
) -> Result<ProviderTarget> {
    let auth = match target.auth {
        schema::ProviderAuthMethod::Bearer {} => ProviderAuth::Bearer,
        schema::ProviderAuthMethod::Header { mut header } => {
            if !validation::valid_header_name(&header) {
                return Err(Error::Config("invalid API key header name"));
            }
            header.make_ascii_lowercase();
            if validation::forbidden_header(&header) {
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

fn build_static_config(
    raw: ConfigFile,
    authority: Option<ca::Authority>,
    upstream_client: Option<Arc<rustls::ClientConfig>>,
) -> Result<Arc<StaticConfig>> {
    if raw.server.listen.port() == 0 {
        return Err(Error::Config("server.listen port must be nonzero"));
    }
    raw.limits.check()?;
    raw.optimize.check(raw.limits.max_connections)?;
    Ok(Arc::new(StaticConfig {
        listen: raw.server.listen,
        policy_file: raw.policy.file,
        secrets_file: raw.secrets.map(|reference| reference.file),
        provider_tls: ProviderTlsConfig {
            ca: raw.provider_auth.ca,
            upstream_ca_file: raw.provider_auth.upstream_ca_file,
            authority,
            upstream_client,
        },
        logging: raw.logging,
        limits: raw.limits,
        optimize: raw.optimize,
    }))
}

fn build_runtime_config(
    static_config: Arc<StaticConfig>,
    policy: PolicyFile,
    credentials: Credentials,
    generation: u64,
) -> Result<Arc<RuntimeConfig>> {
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
    let socks = policy
        .upstream
        .socks
        .as_deref()
        .map(Destination::parse_endpoint)
        .transpose()?;
    let mut auths: HashMap<_, _> = credentials
        .upstream_auths
        .into_iter()
        .map(|(name, auth)| (name, Arc::new(auth)))
        .collect();
    let auth = policy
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
            policy
                .upstream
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
    for (domain, target) in policy.provider_auth.targets {
        let domain = DomainName::parse(&domain)?;
        let target = resolve_provider_target(target, &keys)?;
        if targets.insert(domain, target).is_some() {
            return Err(Error::Config("duplicate provider target domain"));
        }
    }
    Ok(Arc::new(RuntimeConfig {
        generation,
        static_config,
        acl,
        udp_enabled: policy.udp.enabled,
        upstream,
        provider_auth: ProviderAuthConfig { targets },
    }))
}
