//! Network proxy service and configuration for agent-netd.

pub mod acl;
mod app;
pub mod audit;
mod benchmark;
mod cli;
pub mod config;
pub mod destination;
mod diagnostics;
pub mod error;
pub mod outbound;
pub mod provider_auth;
pub mod relay;
mod rpc;
pub mod socks5;
pub mod tcp;

#[cfg(test)]
mod unit_test_kit;

pub fn run() -> std::process::ExitCode {
    cli::run()
}
