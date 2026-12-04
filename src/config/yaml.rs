//! YAML decoding with redacted diagnostics.

use serde::de::DeserializeOwned;

use crate::{Error, FileRole, Result};

use super::MAX_CONFIG_BYTES;

pub(super) fn parse<T: DeserializeOwned>(text: &str, role: FileRole) -> Result<T> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(Error::Config("configuration or credential file exceeds size limit"));
    }
    yaml_serde::from_str(text).map_err(|error| Error::Yaml {
        role,
        location: error
            .location()
            .map(|location| format!(" at line {}, column {}", location.line(), location.column()))
            .unwrap_or_default(),
    })
}
