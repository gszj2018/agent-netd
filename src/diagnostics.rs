use crate::{
    config::schema::{ErrorLogConfig, LogFormat},
    error::{Error, Result},
};

pub(crate) fn init(config: &ErrorLogConfig) -> Result<()> {
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::from(config.level));
    match config.format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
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
