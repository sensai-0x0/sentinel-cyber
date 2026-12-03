//! OCSF Detection Finding (2004) and Incident Finding (2005).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::events::BaseEvent;
use super::ocsf::{Attack, FindingInfo, Osint};
use super::{ConstInt, FindingId, IncidentId};

/// One fingerprint matched one or more events (`finding_info.related_events`). Atomic intel
/// hits carry the OSINT profile (`osint[].uid` = the STIX indicator).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionFinding {
    pub class_uid: ConstInt<2004>,
    pub category_uid: ConstInt<2>,
    #[serde(flatten)]
    pub base: BaseEvent<FindingId>,
    pub finding_info: FindingInfo,
    pub confidence_score: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_alert: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidences: Option<Vec<Map<String, Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub osint: Option<Vec<Osint>>,
}

impl DetectionFinding {
    /// `metadata.uid`.
    #[must_use]
    pub fn uid(&self) -> &FindingId {
        &self.base.metadata.uid
    }

    /// `osint`, empty when absent.
    #[must_use]
    pub fn osint(&self) -> &[Osint] {
        self.osint.as_deref().unwrap_or_default()
    }
}

/// The incident itself. Its members travel in the enclosing
/// [`IncidentBundle`](super::IncidentBundle).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentFinding {
    pub class_uid: ConstInt<2005>,
    pub category_uid: ConstInt<2>,
    #[serde(flatten)]
    pub base: BaseEvent<IncidentId>,
    pub finding_info_list: Vec<FindingInfo>,
    /// Epoch milliseconds: the earliest member event.
    pub start_time: u64,
    /// Epoch milliseconds: the latest member event.
    pub end_time: u64,
    /// Markdown: the triage reasons.
    pub desc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_suspected_breach: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attacks: Option<Vec<Attack>>,
}

impl IncidentFinding {
    /// `metadata.uid`.
    #[must_use]
    pub fn uid(&self) -> &IncidentId {
        &self.base.metadata.uid
    }
}
