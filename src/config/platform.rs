//! Platform-specific configuration validation and resource limits.

use crate::error::{Error, Result};

use super::{
    runtime::{IoOptimizeConfig, OptimizeConfig},
    schema::{IoOptimization, Optimize},
};

pub(crate) const MIN_BUFFER_SIZE: u32 = 1024;

pub(super) fn compile_optimization(raw: Optimize, max_connections: u32) -> Result<OptimizeConfig> {
    let enabled = (cfg!(target_os = "linux") && raw.io.enabled.contains(&IoOptimization::Splice))
        || (cfg!(windows) && raw.io.enabled.contains(&IoOptimization::Rio));
    let io = IoOptimizeConfig {
        enabled,
        buffer_size: raw.io.buffer_size,
        rio: raw.io.rio,
    };
    check_io_optimization(&io, max_connections)?;
    Ok(OptimizeConfig { io })
}

fn check_io_optimization(config: &IoOptimizeConfig, max_connections: u32) -> Result<()> {
    #[cfg(windows)]
    if config.enabled {
        return rio_settings(config, max_connections).map(|_| ());
    }
    #[cfg(not(windows))]
    let _ = max_connections;
    buffer_size(config).map(|_| ())
}

pub(crate) fn buffer_size(config: &IoOptimizeConfig) -> Result<u32> {
    let size = config.buffer_size;
    if !(MIN_BUFFER_SIZE..=i32::MAX as u32).contains(&size) {
        return Err(Error::Config(
            "optimize.io.buffer_size must be in 1024..=2147483647 bytes",
        ));
    }
    Ok(size)
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct RioSettings {
    pub(crate) buffer_size: u32,
    pub(crate) queue_size: u32,
    pub(crate) max_buffers: usize,
    pub(crate) low_watermark: usize,
    pub(crate) depth: u32,
    pub(crate) batch_size: usize,
    pub(crate) completion_budget: usize,
}

#[cfg(windows)]
pub(crate) fn rio_settings(config: &IoOptimizeConfig, max_connections: u32) -> Result<RioSettings> {
    use windows_sys::Win32::Networking::WinSock::RIO_MAX_CQ_SIZE;

    let buffer_size = buffer_size(config)?;
    let rio = config
        .rio
        .as_ref()
        .ok_or(Error::Config("enabled RIO requires optimize.io.rio"))?;
    if !(1..=RIO_MAX_CQ_SIZE).contains(&rio.queue_size) {
        return Err(Error::Config(
            "optimize.io.rio.queue_size must be in 1..=RIO_MAX_CQ_SIZE",
        ));
    }
    if rio.max_buffers < 4 {
        return Err(Error::Config("optimize.io.rio.max_buffers must be at least 4"));
    }
    if rio.low_watermark > rio.max_buffers {
        return Err(Error::Config(
            "optimize.io.rio.low_watermark must not exceed max_buffers",
        ));
    }
    if !(1..=256).contains(&rio.depth) {
        return Err(Error::Config("optimize.io.rio.depth must be in 1..=256"));
    }
    if !(1..=1024).contains(&rio.batch_size) {
        return Err(Error::Config("optimize.io.rio.batch_size must be in 1..=1024"));
    }
    if !(1..=65536).contains(&rio.completion_budget) {
        return Err(Error::Config("optimize.io.rio.completion_budget must be in 1..=65536"));
    }
    if max_connections == 0 {
        return Err(Error::Config("RIO connection limit must be positive"));
    }
    if max_connections as usize > tokio::sync::Semaphore::MAX_PERMITS {
        return Err(Error::Config("connection limit exceeds RIO semaphore capacity"));
    }
    Ok(RioSettings {
        buffer_size,
        queue_size: rio.queue_size,
        max_buffers: rio.max_buffers as usize,
        low_watermark: rio.low_watermark as usize,
        depth: rio.depth,
        batch_size: rio.batch_size as usize,
        completion_budget: rio.completion_budget as usize,
    })
}
