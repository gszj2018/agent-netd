use std::{collections::HashMap, fmt};

use serde::Deserialize;

use crate::{Error, Result};

#[cfg(test)]
#[path = "../unit_tests/config/secrets_tests.rs"]
mod tests;

const MAX_HEADER_VALUE_BYTES: usize = 8192;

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
    pub(super) fn from_string(value: String) -> Self {
        Self(value)
    }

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
    pub username: SecretValue,
    pub password: SecretValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    pub api_keys: HashMap<String, ApiKey>,
    pub upstream_auths: HashMap<String, UpstreamAuth>,
}

impl Credentials {
    pub(super) fn empty() -> Self {
        Self {
            api_keys: HashMap::new(),
            upstream_auths: HashMap::new(),
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        if self.api_keys.len() + self.upstream_auths.len() > 1024 {
            return Err(Error::Config("too many credentials"));
        }
        for (name, key) in &self.api_keys {
            if !valid_reference(name) {
                return Err(Error::Config("invalid credential name"));
            }
            key.validate()?;
        }
        for (name, auth) in &self.upstream_auths {
            if !valid_reference(name)
                || ![&auth.username, &auth.password]
                    .iter()
                    .all(|s| (1..=255).contains(&s.expose_secret().len()))
            {
                return Err(Error::Config("invalid upstream auth"));
            }
        }
        Ok(())
    }
}

pub(super) fn valid_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_VALUE_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

pub(super) fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(super) fn forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-encoding"
            | "expect"
            | "via"
            | "forwarded"
    ) || name.starts_with("proxy-")
        || name.starts_with("x-forwarded-")
}
