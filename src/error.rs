use std::{fmt, io, path::PathBuf};

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileRole {
    MainConfig,
    Policy,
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
            Self::Policy => "policy configuration",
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
    #[error("{0}")]
    Address(&'static str),
    #[error("{0}")]
    Rule(&'static str),
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("{message} {role}: {path:?}")]
    File {
        role: FileRole,
        path: PathBuf,
        message: &'static str,
    },
    #[error("invalid YAML in {role}: {source}")]
    Yaml { role: FileRole, source: yaml_serde::Error },
    #[error("invalid YAML in {role}{location}")]
    RedactedYaml { role: FileRole, location: String },
    #[error("could not initialize service diagnostics")]
    Diagnostics,
    #[error("could not {operation}: {source}")]
    Service { operation: &'static str, source: io::Error },
    #[error("request audit logging failed")]
    Audit,
    #[error("not implemented in this development stage: {0}")]
    Unsupported(&'static str),
}
