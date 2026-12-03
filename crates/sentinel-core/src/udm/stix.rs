//! STIX 2.1 intel (ADR 0006): indicators with deterministic IDs.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::ocsf::{Extra, origin_labels};
use super::{IndicatorType, StixIndicatorId, StixSpecVersion, Timestamp};

/// A kill chain phase (closed in the schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillChainPhase {
    pub kill_chain_name: String,
    pub phase_name: String,
}

/// A STIX 2.1 Indicator SDO. Sentinel profile: deterministic ID
/// ([`stix_indicator_id`](super::ids::stix_indicator_id)), origin in `labels`.
///
/// STIX objects are open: properties this mirror does not model are kept in [`Self::extra`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Indicator {
    #[serde(rename = "type")]
    pub object_type: IndicatorType,
    pub spec_version: StixSpecVersion,
    pub id: StixIndicatorId,
    pub created: Timestamp,
    pub modified: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicator_types: Option<Vec<String>>,
    pub pattern: String,
    pub pattern_type: String,
    pub valid_from: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_chain_phases: Option<Vec<KillChainPhase>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_references: Option<Vec<Map<String, Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_marking_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_ref: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl Indicator {
    /// Every `origin:*` label.
    pub fn origin_labels(&self) -> impl Iterator<Item = &str> {
        origin_labels(&self.labels)
    }
}
