//! Compile validated configuration into an immutable, shareable snapshot.

use std::{
    collections::HashMap,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    acl::{AccessPolicy, HostRules},
    destination::{Destination, DomainName},
    error::{Error, FileRole, Result},
};

use self::{
    files::{OpenedFile, mode::Protection},
    runtime::{CaStatus, ProviderAuth, ProviderAuthConfig, ProviderTarget, RuntimeConfig, UpstreamConfig},
    schema::{ConfigFile, Credentials},
    secrets::ApiKey,
    yaml::{parse, parse_credentials},
};

mod files;
pub mod runtime;
mod schema;
pub mod secrets;
mod validation;
mod yaml;

#[cfg(test)]
#[path = "../unit_tests/config/mod_tests.rs"]
mod tests;

const MAX_CONFIG_BYTES: usize = 1024 * 1024;

pub(crate) fn check_absolute_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Config("path must be absolute"));
    }
    Ok(())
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
    pub fn open_request_log(self) -> Result<(Arc<RuntimeConfig>, File)> {
        let log = files::open_request_log(&self.config.logging.request.file, &self.inputs)?;
        Ok((self.config, log))
    }

    pub(crate) fn check_ca_required(&self) -> Result<()> {
        let provider = &self.config.provider_auth;
        if provider.has_targets() && provider.ca_status == CaStatus::Absent {
            return Err(Error::Config(
                "provider credential injection requires an existing CA; run agent-netd ca --config PATH first",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_ca_creation(&self) -> Result<()> {
        let Some(ca) = &self.config.provider_auth.ca else {
            return Err(Error::Config("ca requires provider_auth.ca"));
        };
        files::check_ca_outputs(&ca.cert_file, &ca.key_file)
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
        let value = parse_credentials(&files::read_text(&mut file, MAX_CONFIG_BYTES)?)?;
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
    let ca_status = if let Some(ca) = &raw.provider_auth.ca {
        let cert = files::open_optional(FileRole::CaCertificate, &ca.cert_file, Protection::Trusted)?;
        let key = files::open_optional(FileRole::CaPrivateKey, &ca.key_file, Protection::Private)?;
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
    let config = build_runtime_config(raw, credentials, path.to_path_buf(), ca_status)?;
    Ok(ConfigCandidate { config, inputs })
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

fn build_runtime_config(
    raw: ConfigFile,
    credentials: Credentials,
    config_path: PathBuf,
    ca_status: CaStatus,
) -> Result<Arc<RuntimeConfig>> {
    if raw.server.listen.port() == 0 {
        return Err(Error::Config("server.listen port must be nonzero"));
    }
    raw.limits.check()?;
    let acl = AccessPolicy::new(
        raw.acl.default,
        raw.acl
            .rules
            .into_iter()
            .map(schema::AclRule::compile)
            .collect::<Result<_>>()?,
    );
    let socks = raw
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
        let target = resolve_provider_target(target, &keys)?;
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
            ca: raw.provider_auth.ca,
            upstream_ca_file: raw.provider_auth.upstream_ca_file,
            targets,
            ca_status,
        },
        logging: raw.logging,
        limits: raw.limits,
    }))
}
