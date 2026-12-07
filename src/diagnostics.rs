use tracing_subscriber::{
    filter::{FilterFn, LevelFilter, filter_fn},
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

use crate::{
    config::runtime::{ErrorLogConfig, LogFormat, LogLevel},
    error::{Error, Result},
};

#[cfg(test)]
#[path = "unit_tests/diagnostics_tests.rs"]
mod tests;

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Trace => Self::TRACE,
        }
    }
}

fn source_filter(enabled: bool) -> FilterFn<impl Fn(&tracing::Metadata<'_>) -> bool> {
    // Dependency diagnostics can contain unredacted HTTP fields and TLS data.
    filter_fn(move |metadata| !enabled || metadata.target().starts_with("agent_netd::"))
}

pub(crate) fn init(config: &ErrorLogConfig) -> Result<()> {
    let subscriber = tracing_subscriber::registry()
        .with(LevelFilter::from_level(tracing::Level::from(config.level)))
        .with(source_filter(config.filter_source));
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false);
    match config.format {
        LogFormat::Text => subscriber.with(layer).try_init(),
        LogFormat::Json => subscriber.with(layer.json()).try_init(),
    }
    .map_err(|_| Error::Diagnostics)
}

pub(crate) fn report_failure(error: &Error) {
    if tracing::enabled!(tracing::Level::ERROR) {
        tracing::error!(error = %error, "Command failed");
    } else {
        eprintln!("{error}");
    }
}
