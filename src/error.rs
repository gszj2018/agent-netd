use std::{fmt, path::PathBuf};

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRole {
    MainConfig,
    Credentials,
    UpstreamCa,
    CaCertificate,
    CaPrivateKey,
    CaOutput,
    RequestLog,
}

impl fmt::Display for FileRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MainConfig => "main configuration",
            Self::Credentials => "credentials",
            Self::UpstreamCa => "upstream CA",
            Self::CaCertificate => "CA certificate",
            Self::CaPrivateKey => "CA private key",
            Self::CaOutput => "CA output",
            Self::RequestLog => "request log",
        })
    }
}

/// Credential diagnostics exclude sensitive values and parser source text.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid domain name")]
    Domain,
    #[error("invalid domain rule")]
    DomainRule,
    #[error("invalid CIDR")]
    Cidr,
    #[error("invalid destination port")]
    Port,
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("cannot access {role}: {path:?}")]
    File { role: FileRole, path: PathBuf },
    #[error("invalid Unix mode for {role}: {path:?}")]
    FileMode { role: FileRole, path: PathBuf },
    #[error("cannot identify {role}: {path:?}")]
    FileIdentity { role: FileRole, path: PathBuf },
    #[error("invalid YAML in {role}: {source}")]
    Yaml { role: FileRole, source: yaml_serde::Error },
    #[error("invalid YAML in {role}{location}")]
    RedactedYaml { role: FileRole, location: String },
    #[error("could not initialize service diagnostics")]
    Diagnostics,
    #[error("not implemented in this development stage: {0}")]
    Unsupported(&'static str),
}
