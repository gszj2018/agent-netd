//! Platform-specific configuration validation and resource limits.

#[cfg(windows)]
use crate::error::Error;
use crate::error::Result;

use super::runtime::IoOptimizeConfig;

pub(super) fn check_io_optimization(config: &IoOptimizeConfig, max_connections: u32) -> Result<()> {
    #[cfg(windows)]
    if config.enabled && rio_completion_capacity(max_connections).is_none() {
        return Err(Error::Config("connection limit exceeds RIO completion queue capacity"));
    }
    #[cfg(not(windows))]
    let _ = (config, max_connections);
    Ok(())
}

#[cfg(windows)]
pub(crate) fn rio_completion_capacity(max_connections: u32) -> Option<u32> {
    // Two sockets per relay, with one outstanding send and receive per socket.
    max_connections
        .checked_mul(4)
        .filter(|&size| size > 0 && size <= windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE)
}
