//! Findings: one fingerprint matched one or more events.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use super::{
    Confidence, EventId, FindingId, IndicatorId, Producer, TechniqueId, Timestamp, UdmVersion,
};
use crate::Severity;

/// Fingerprint layer, cheapest first (rules/detection-engineering.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FingerprintLayer {
    Atomic,
    Behavioural,
    Sequence,
    Statistical,
}

/// Which fingerprint (and version) matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintRef {
    /// e.g. `fp-cred-lsass-dump`.
    pub id: String,
    pub version: NonZeroU32,
    pub layer: FingerprintLayer,
}

/// One fingerprint match. Its ID is UUIDv5 of
/// `finding:<fingerprint id>@<version>:<sorted event ids joined by ,>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: FindingId,
    pub udm_version: UdmVersion,
    pub fingerprint: FingerprintRef,
    pub techniques: Vec<TechniqueId>,
    pub confidence: Confidence,
    pub severity: Severity,
    pub event_refs: Vec<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intel_refs: Option<Vec<IndicatorId>>,
    pub evidence: Vec<String>,
    pub observed_at: Timestamp,
    pub producer: Producer,
}
