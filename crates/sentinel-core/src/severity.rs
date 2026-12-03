//! The triage severity scale. On the wire, severities are OCSF `severity_id`s
//! ([`crate::udm::SeverityId`]); this enum is the five levels Sentinel assigns.

use serde::{Deserialize, Serialize};

/// Alert severity, ordered from least to most severe so that `>=` comparisons
/// express "at least this bad".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// The lowest severity that is forwarded to OpenCTI.
    pub const FORWARD_THRESHOLD: Self = Self::High;

    /// Whether an alert of this severity leaves the pipeline for OpenCTI.
    #[must_use]
    pub fn is_forwarded(self) -> bool {
        self >= Self::FORWARD_THRESHOLD
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_high_and_critical_are_forwarded() {
        let forwarded: Vec<_> = [
            Severity::Informational,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ]
        .into_iter()
        .filter(|s| s.is_forwarded())
        .collect();
        assert_eq!(forwarded, [Severity::High, Severity::Critical]);
    }

    #[test]
    fn serialises_lowercase() {
        let json = serde_json::to_string(&Severity::Critical).unwrap();
        assert_eq!(json, "\"critical\"");
    }
}
