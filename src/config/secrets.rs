//! Credential models and validation of the credential file.

use std::collections::HashMap;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::error::{Error, Result};

use super::validation::{valid_header_value, valid_reference};

#[cfg(test)]
#[path = "../unit_tests/config/secrets_tests.rs"]
mod tests;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    value: SecretString,
}

impl ApiKey {
    pub fn value(&self) -> &SecretString {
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
    pub password: SecretString,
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
    #[serde(default)]
    pub(super) api_keys: HashMap<String, ApiKey>,
    #[serde(default)]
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
