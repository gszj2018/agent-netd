use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{
    destination::{DomainName, Host},
    error::{Error, Result},
};

#[cfg(test)]
#[path = "unit_tests/acl_tests.rs"]
mod tests;

#[derive(Clone, Debug)]
enum DomainRule {
    Exact(DomainName),
    Suffix(DomainName),
    Wildcard(DomainName),
}

impl DomainRule {
    fn parse(input: &str) -> Result<Self> {
        let (name, constructor): (_, fn(DomainName) -> Self) = if let Some(name) = input.strip_prefix("*.") {
            (name, Self::Wildcard)
        } else if let Some(name) = input.strip_prefix('.') {
            (name, Self::Suffix)
        } else {
            (input, Self::Exact)
        };
        Ok(constructor(
            DomainName::parse(name).map_err(|_| Error::Rule("invalid domain rule"))?,
        ))
    }

    fn matches(&self, host: &DomainName) -> bool {
        let name = host.as_str();
        match self {
            Self::Exact(base) => name == base.as_str(),
            Self::Suffix(base) => name == base.as_str() || subdomain(name, base).is_some(),
            Self::Wildcard(base) => subdomain(name, base).is_some_and(|prefix| !prefix.contains('.')),
        }
    }
}

fn subdomain<'a>(name: &'a str, base: &DomainName) -> Option<&'a str> {
    name.strip_suffix(base.as_str())?
        .strip_suffix('.')
        .filter(|label| !label.is_empty())
}

#[derive(Clone, Debug)]
enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    fn parse(input: &str) -> Result<Self> {
        let (addr, prefix) = match input.split_once('/') {
            Some((addr, prefix)) => {
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::Rule("invalid CIDR"));
                }
                (
                    addr,
                    Some(prefix.parse::<u32>().map_err(|_| Error::Rule("invalid CIDR"))?),
                )
            }
            None => (input, None),
        };
        let addr = addr.parse::<IpAddr>().map_err(|_| Error::Rule("invalid CIDR"))?;
        let prefix = prefix.unwrap_or(if addr.is_ipv4() { 32 } else { 128 });
        match addr {
            IpAddr::V4(ip) if prefix <= 32 => {
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                Ok(Self::V4 {
                    network: u32::from(ip) & mask,
                    mask,
                })
            }
            IpAddr::V6(ip) if prefix <= 128 => {
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                Ok(Self::V6 {
                    network: u128::from(ip) & mask,
                    mask,
                })
            }
            _ => Err(Error::Rule("invalid CIDR")),
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == *network,
            (Self::V6 { network, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == *network,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
enum HostMatcher {
    Domain(DomainRule),
    Cidr(Cidr),
}

#[derive(Clone, Debug)]
pub struct HostRule(HostMatcher);

impl HostRule {
    pub fn domain(input: &str) -> Result<Self> {
        Ok(Self(HostMatcher::Domain(DomainRule::parse(input)?)))
    }

    pub fn cidr(input: &str) -> Result<Self> {
        Ok(Self(HostMatcher::Cidr(Cidr::parse(input)?)))
    }

    fn matches(&self, host: &Host) -> bool {
        match (&self.0, host) {
            (HostMatcher::Domain(rule), Host::Domain(name)) => rule.matches(name),
            (HostMatcher::Cidr(rule), Host::Ip(ip)) => rule.matches(*ip),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct HostRules(Vec<HostRule>);

impl HostRules {
    pub fn new(rules: Vec<HostRule>) -> Self {
        Self(rules)
    }

    pub fn matches(&self, host: &Host) -> bool {
        self.0.iter().any(|rule| rule.matches(host))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum AccessAction {
    Allow,
    Deny,
}

#[derive(Clone, Debug)]
pub struct AccessRule {
    pub matcher: HostRule,
    pub action: AccessAction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    DenyRule,
    AllowRule,
    Default,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AccessDecision {
    pub allowed: bool,
    pub reason: DecisionReason,
}

#[derive(Clone, Debug)]
pub struct AccessPolicy {
    default: AccessAction,
    rules: Vec<AccessRule>,
}

impl AccessPolicy {
    pub fn new(default: AccessAction, rules: Vec<AccessRule>) -> Self {
        Self { default, rules }
    }

    pub fn decide(&self, host: &Host) -> AccessDecision {
        if let Some(rule) = self.rules.iter().find(|rule| rule.matcher.matches(host)) {
            return AccessDecision {
                allowed: rule.action == AccessAction::Allow,
                reason: match rule.action {
                    AccessAction::Allow => DecisionReason::AllowRule,
                    AccessAction::Deny => DecisionReason::DenyRule,
                },
            };
        }
        AccessDecision {
            allowed: self.default == AccessAction::Allow,
            reason: DecisionReason::Default,
        }
    }
}
