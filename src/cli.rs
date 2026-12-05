use std::{net::SocketAddr, path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand};

use crate::{
    config::{ConfigCandidate, check_absolute_path, load_config, runtime::CaStatus},
    diagnostics,
    error::{Error, Result},
};

#[cfg(test)]
#[path = "unit_tests/cli_tests.rs"]
mod tests;

#[derive(Debug, Parser)]
#[command(version, about = "SOCKS5 network proxy for agent sandboxes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Serve {
        #[arg(long, help = "Path to the configuration file")]
        config: PathBuf,
        #[command(flatten)]
        rpc: RpcOptions,
        #[arg(long, conflicts_with_all = ["rpc_tcp", "rpc_unix", "rpc_named_pipe"])]
        rpc_systemd: bool,
    },
    Check {
        #[arg(long, help = "Path to the configuration file")]
        config: PathBuf,
    },
    Ca {
        #[arg(long, help = "Path to the configuration file")]
        config: PathBuf,
    },
    Reload {
        #[command(flatten)]
        rpc: RpcOptions,
    },
}

#[derive(Args, Debug)]
#[group(multiple = false)]
struct RpcOptions {
    #[arg(long)]
    rpc_tcp: Option<SocketAddr>,
    #[arg(long, help = "Absolute path to the RPC Unix socket")]
    rpc_unix: Option<PathBuf>,
    #[arg(long)]
    rpc_named_pipe: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum RpcEndpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    NamedPipe(String),
    Systemd,
}

impl RpcOptions {
    fn endpoint(self, systemd: bool) -> Result<Option<RpcEndpoint>> {
        if let Some(addr) = self.rpc_tcp {
            if addr.port() == 0 {
                return Err(Error::Config("RPC TCP port must be nonzero"));
            }
            return Ok(Some(RpcEndpoint::Tcp(addr)));
        }
        if let Some(path) = self.rpc_unix {
            if !cfg!(unix) {
                return Err(Error::Unsupported("AF_UNIX RPC on this platform"));
            }
            check_absolute_path(&path)?;
            return Ok(Some(RpcEndpoint::Unix(path)));
        }
        if let Some(name) = self.rpc_named_pipe {
            if !cfg!(windows) {
                return Err(Error::Unsupported("NamedPipe RPC on this platform"));
            }
            let valid = name.strip_prefix(r"\\.\pipe\").is_some_and(|part| {
                !part.is_empty() && !part.contains(['\\', '/', '\0']) && !part.chars().any(char::is_control)
            });
            if !valid || name.encode_utf16().count() > 256 {
                return Err(Error::Config("invalid local NamedPipe name"));
            }
            return Ok(Some(RpcEndpoint::NamedPipe(name)));
        }
        if systemd {
            if !cfg!(target_os = "linux") {
                return Err(Error::Unsupported("systemd RPC on this platform"));
            }
            return Ok(Some(RpcEndpoint::Systemd));
        }
        Ok(None)
    }
}

impl Cli {
    fn execute(self) -> Result<()> {
        match self.command {
            Command::Check { config } => {
                let candidate = load_config(&config)?;
                candidate.check_existing_log()?;
                check_stage_support(&candidate)?;
                println!("Configuration passed stage-one static checks; runtime checks are not implemented yet.");
                Ok(())
            }
            Command::Serve {
                config,
                rpc,
                rpc_systemd,
            } => {
                let _endpoint = rpc.endpoint(rpc_systemd)?;
                let candidate = load_config(&config)?;
                diagnostics::init(&candidate.config().logging.error)?;
                candidate.check_ca_required()?;
                Err(Error::Unsupported("SOCKS5 service"))
            }
            Command::Ca { config } => {
                let candidate = load_config(&config)?;
                candidate.check_ca_creation()?;
                Err(Error::Unsupported("CA generation"))
            }
            Command::Reload { rpc } => {
                rpc.endpoint(false)?
                    .ok_or(Error::Config("reload requires an RPC endpoint"))?;
                Err(Error::Unsupported("RPC reload client"))
            }
        }
    }
}

/// Stage one can validate paths and policy, but cannot validate TLS material.
fn check_stage_support(candidate: &ConfigCandidate) -> Result<()> {
    candidate.check_ca_required()?;
    let provider = &candidate.config().provider_auth;
    if provider.has_targets()
        || provider.upstream_ca_file.is_some()
        || provider.ca_status == CaStatus::PresentUnverified
    {
        return Err(Error::Unsupported("CA and TLS configuration checks"));
    }
    Ok(())
}

pub(super) fn run() -> ExitCode {
    match Cli::parse().execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostics::report_failure(&error);
            ExitCode::FAILURE
        }
    }
}
