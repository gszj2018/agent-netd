//! Credential models and validation of the credential file.

use std::{collections::HashMap, fmt};

use serde::Deserialize;

use crate::error::{Error, Result};

use super::validation::{valid_header_value, valid_reference};

#[cfg(test)]
#[path = "../unit_tests/config/secrets_tests.rs"]
mod tests;

/// A sensitive string with an explicitly redacted Debug implementation and no
/// Display implementation. This does not promise automatic memory zeroization.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct SecretValue(String);

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl SecretValue {
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    value: SecretValue,
}

impl ApiKey {
    pub fn value(&self) -> &SecretValue {
        &self.value
    }

    fn validate(&self) -> Result<()> {
        if !valid_header_value(self.value.expose_secret()) {
            return Err(Error::Config("invalid API key value"));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamAuth {
    pub username: String,
    pub password: SecretValue,
}

impl UpstreamAuth {
    fn validate(&self) -> Result<()> {
        if !(1..=255).contains(&self.username.len()) || !(1..=255).contains(&self.password.expose_secret().len()) {
            return Err(Error::Config("invalid upstream auth"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    pub(super) api_keys: HashMap<String, ApiKey>,
    pub(super) upstream_auths: HashMap<String, UpstreamAuth>,
}

impl Credentials {
    pub(super) fn empty() -> Self {
        Self {
            api_keys: HashMap::new(),
            upstream_auths: HashMap::new(),
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        for (name, key) in &self.api_keys {
            if !valid_reference(name) {
                return Err(Error::Config("invalid credential name"));
            }
            key.validate()?;
        }
        for (name, auth) in &self.upstream_auths {
            if !valid_reference(name) {
                return Err(Error::Config("invalid upstream auth"));
            }
            auth.validate()?;
        }
        Ok(())
    }
}
