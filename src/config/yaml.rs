//! YAML decoding with redacted diagnostics for credentials.

use serde::de::DeserializeOwned;

use crate::error::{Error, FileRole, Result};

use super::secrets::Credentials;

#[cfg(test)]
#[path = "../unit_tests/config/yaml_tests.rs"]
mod tests;

pub(super) fn parse<T: DeserializeOwned>(text: &str, role: FileRole) -> Result<T> {
    yaml_serde::from_str(text).map_err(|source| Error::Yaml { role, source })
}

pub(super) fn parse_credentials(text: &str) -> Result<Credentials> {
    yaml_serde::from_str(text).map_err(|error| Error::RedactedYaml {
        role: FileRole::Credentials,
        location: error
            .location()
            .map(|location| format!(" at line {}, column {}", location.line(), location.column()))
            .unwrap_or_default(),
    })
}
