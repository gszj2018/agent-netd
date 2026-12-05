use std::fmt;

use serde::Deserialize;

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamAuth {
    pub username: String,
    pub password: SecretValue,
}
