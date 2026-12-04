//! Configuration and policy primitives for agent-netd.

pub use acl::{AccessAction, AccessDecision, AccessPolicy, AccessRule, DecisionReason, HostRule, HostRules};
pub use config::{
    ApiKey, CaConfig, CaStatus, ConfigCandidate, ErrorLogConfig, Limits, LogFormat, LogLevel, LoggingConfig,
    OpenedFile, ProviderAuth, ProviderAuthConfig, ProviderTarget, RequestLogConfig, RuntimeConfig, SecretValue,
    UpstreamAuth, UpstreamConfig, load_config,
};
pub use destination::{Destination, DomainName, Host};
pub use error::{Error, FileRole, Result};

mod acl;
mod cli;
mod config;
mod destination;
mod diagnostics;
mod error;

pub fn run() -> std::process::ExitCode {
    cli::run()
}
