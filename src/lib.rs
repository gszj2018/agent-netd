//! Configuration and policy primitives for agent-netd.

pub mod acl;
mod cli;
pub mod config;
pub mod destination;
mod diagnostics;
pub mod error;

#[cfg(test)]
mod unit_test_kit;

pub fn run() -> std::process::ExitCode {
    cli::run()
}
