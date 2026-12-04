//! The environment switch and the services (ADR 0015 §1, §6.2).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// The one environment switch: exactly `dev`, `test` or `prod` (ADR 0015 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Dev,
    Test,
    Prod,
}

impl Environment {
    pub const ALL: [Self; 3] = [Self::Dev, Self::Test, Self::Prod];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Prod => "prod",
        }
    }

    /// Exact match only: values are never trimmed or case-folded (`Prod`, ` prod` are invalid).
    #[must_use]
    pub fn parse_exact(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.as_str() == text)
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the environment was decided (the summary's `environment_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvironmentSource {
    /// Set to a valid value.
    Env,
    /// Unset or empty, so `prod`.
    Default,
    /// Invalid or duplicated, so evaluated as `prod`.
    Invalid,
}

/// A Sentinel service, as the registry names it in `owners` and `services`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Service {
    #[serde(rename = "sentineld")]
    Sentineld,
    #[serde(rename = "sentinel-cti")]
    SentinelCti,
    #[serde(rename = "sentinel-analysis")]
    SentinelAnalysis,
    #[serde(rename = "simulator")]
    Simulator,
    #[serde(rename = "harness")]
    Harness,
}

impl Service {
    pub const ALL: [Self; 5] = [
        Self::Sentineld,
        Self::SentinelCti,
        Self::SentinelAnalysis,
        Self::Simulator,
        Self::Harness,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sentineld => "sentineld",
            Self::SentinelCti => "sentinel-cti",
            Self::SentinelAnalysis => "sentinel-analysis",
            Self::Simulator => "simulator",
            Self::Harness => "harness",
        }
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The name is not one of the five services.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a Sentinel service name")]
pub struct UnknownService;

impl FromStr for Service {
    type Err = UnknownService;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str() == text)
            .ok_or(UnknownService)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environments_parse_exactly() {
        assert_eq!(Environment::parse_exact("prod"), Some(Environment::Prod));
        for bad in ["Prod", " prod", "prod ", "production", "", "PROD"] {
            assert_eq!(Environment::parse_exact(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn services_round_trip_through_their_names() {
        for service in Service::ALL {
            assert_eq!(service.as_str().parse::<Service>(), Ok(service));
        }
        assert_eq!("sentinel_cti".parse::<Service>(), Err(UnknownService));
    }
}
