//! Platform-specific configuration validation and resource limits.

#[cfg(any(target_os = "linux", windows))]
use crate::error::Error;
use crate::error::Result;

use super::runtime::IoOptimizeConfig;

pub(super) fn check_io_optimization(config: &IoOptimizeConfig, max_connections: u32) -> Result<()> {
    #[cfg(target_os = "linux")]
    if config.enabled {
        buffer_size(config)?;
    }
    #[cfg(windows)]
    if config.enabled {
        rio_settings(config, max_connections)?;
    }
    #[cfg(not(windows))]
    let _ = max_connections;
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = config;
    Ok(())
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) fn buffer_size(config: &IoOptimizeConfig) -> Result<u32> {
    let size = config
        .buffer_size
        .ok_or(Error::Config("enabled I/O optimization requires buffer_size"))?;
    if !(1..=i32::MAX as u32).contains(&size) {
        return Err(Error::Config(
            "I/O buffer size must be positive and fit in a signed 32-bit integer",
        ));
    }
    Ok(size)
}

#[cfg(windows)]
pub(crate) fn rio_settings(config: &IoOptimizeConfig, max_connections: u32) -> Result<(u32, u32)> {
    let buffer_size = buffer_size(config)?;
    let queue_size = config
        .queue_size
        .ok_or(Error::Config("enabled RIO optimization requires queue_size"))?;
    if queue_size == 0 {
        return Err(Error::Config("I/O queue size must be positive"));
    }
    if queue_size > windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE {
        return Err(Error::Config("I/O queue size exceeds RIO completion queue capacity"));
    }
    if max_connections == 0 {
        return Err(Error::Config("RIO connection limit must be positive"));
    }
    if max_connections as usize > tokio::sync::Semaphore::MAX_PERMITS {
        return Err(Error::Config("connection limit exceeds RIO semaphore capacity"));
    }
    Ok((buffer_size, queue_size))
}
