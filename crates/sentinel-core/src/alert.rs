//! The triaged alert: the single object that crosses from Rust to Python.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Severity;

/// Version of the wire contract. Bump on any breaking change to
/// [`TriagedAlert`] and add a new schema file alongside the old one.
pub const CONTRACT_VERSION: &str = "1";

/// A match between an event and a known attack fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintMatch {
    /// Stable identifier of the fingerprint in the library, e.g. `fp-cred-dump-lsass-001`.
    pub fingerprint_id: String,
    /// MITRE ATT&CK technique ID, e.g. `T1003.001`.
    pub attack_technique: String,
    /// Confidence in `[0.0, 1.0]`.
    pub confidence: f32,
    /// Human-readable evidence for why the fingerprint matched.
    pub evidence: Vec<String>,
}

/// An event that survived triage, with the reasoning that got it there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriagedAlert {
    pub contract_version: String,
    /// Deterministic ID derived from the source document; used for idempotent upserts.
    pub alert_id: String,
    /// `_index` and `_id` of the originating OpenSearch document.
    pub source_index: String,
    pub source_id: String,
    pub observed_at: DateTime<Utc>,
    pub triaged_at: DateTime<Utc>,
    pub severity: Severity,
    /// Every rule or score that contributed to the severity. Never empty.
    pub triage_reasons: Vec<String>,
    pub fingerprints: Vec<FingerprintMatch>,
    /// The normalised (ECS-shaped) event body.
    pub event: serde_json::Value,
}
