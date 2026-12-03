//! The incident bundle: everything one piece of malicious activity is made of, closed under
//! reference (ADR 0003, ADR 0006 layer 3). The payload of `sentinel.incidents` and
//! `sentinel.analysed` (inside an [`IncidentMessage`](super::IncidentMessage)).

use serde::{Deserialize, Serialize};

use super::ocsf::Tactic;
use super::{
    AnalysisNote, DetectionFinding, Entity, FindingId, IncidentFinding, IncidentId, Indicator,
    NonEmpty, NonEmptyString, OcsfEvent, Origin, Producer, SentinelSeverityId, TechniqueId,
    Timestamp, Tlp, UdmVersion,
};

/// One step of the observed TTP chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TechniqueStep {
    pub technique: TechniqueId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactic: Option<Tactic>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub finding_refs: NonEmpty<FindingId>,
}

/// An incident and all its members; see [`integrity`](super::integrity). Its ID is UUIDv5 of
/// `incident:<seed finding id>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentBundle {
    pub udm_version: UdmVersion,
    pub id: IncidentId,
    pub origin: Origin,
    pub tlp: Tlp,
    pub title: String,
    /// Why the incident has its severity. Never empty.
    pub triage_reasons: NonEmpty<NonEmptyString>,
    pub incident: IncidentFinding,
    pub findings: NonEmpty<DetectionFinding>,
    /// Member events keep their own severity: low steps of a high chain are carried.
    pub events: NonEmpty<OcsfEvent>,
    pub entities: Vec<Entity>,
    /// Ordered by `first_seen`: the observed TTP chain.
    pub chain: NonEmpty<TechniqueStep>,
    pub indicators: Vec<Indicator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<Vec<AnalysisNote>>,
    pub producer: Producer,
}

impl IncidentBundle {
    /// The incident's severity.
    #[must_use]
    pub fn severity_id(&self) -> SentinelSeverityId {
        self.incident.base.severity_id
    }

    /// Whether this incident may be published to OpenCTI (severity High or Critical).
    #[must_use]
    pub fn is_forwarded(&self) -> bool {
        self.severity_id().is_forwarded()
    }

    /// `analysis`, empty when absent.
    #[must_use]
    pub fn analysis(&self) -> &[AnalysisNote] {
        self.analysis.as_deref().unwrap_or_default()
    }
}
