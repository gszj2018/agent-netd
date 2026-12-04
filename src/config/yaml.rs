//! YAML decoding with redacted diagnostics for credentials.

use serde::de::DeserializeOwned;

use crate::{Error, FileRole, Result};

use super::{MAX_CONFIG_BYTES, secrets::Credentials};

#[cfg(test)]
#[path = "../unit_tests/config/yaml_tests.rs"]
mod tests;

fn check_size(text: &str) -> Result<()> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(Error::Config("configuration or credential file exceeds size limit"));
    }
    Ok(())
}

pub(super) fn parse<T: DeserializeOwned>(text: &str, role: FileRole) -> Result<T> {
    check_size(text)?;
    yaml_serde::from_str(text).map_err(|source| Error::Yaml { role, source })
}

pub(super) fn parse_credentials(text: &str) -> Result<Credentials> {
    check_size(text)?;
    yaml_serde::from_str(text).map_err(|error| Error::RedactedYaml {
        role: FileRole::Credentials,
        location: error
            .location()
            .map(|location| format!(" at line {}, column {}", location.line(), location.column()))
            .unwrap_or_default(),
    })
}
