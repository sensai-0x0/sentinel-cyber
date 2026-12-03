//! Incidents: everything that makes up one piece of malicious activity. The bus payload.

use serde::{Deserialize, Serialize};

use super::{
    AnalysisNote, Entity, Event, Finding, FindingId, IncidentId, Indicator, Origin, Producer,
    TechniqueId, Timestamp, Tlp, UdmVersion,
};
use crate::Severity;

/// One step of the observed TTP chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TechniqueStep {
    pub technique: TechniqueId,
    /// ATT&CK tactic shortname, e.g. `credential-access`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactic: Option<String>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub finding_refs: Vec<FindingId>,
}

/// An incident, closed under reference (ADR 0003); see [`super::integrity`].
/// Its ID is UUIDv5 of `incident:<seed finding id>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incident {
    pub id: IncidentId,
    pub udm_version: UdmVersion,
    pub origin: Origin,
    pub title: String,
    pub severity: Severity,
    /// Why the incident has its severity. Never empty.
    pub triage_reasons: Vec<String>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    /// Ordered by `first_seen`: the observed TTP chain.
    pub techniques: Vec<TechniqueStep>,
    pub findings: Vec<Finding>,
    /// Member events keep their own severity: low steps of a high chain are carried.
    pub events: Vec<Event>,
    pub entities: Vec<Entity>,
    pub indicators: Vec<Indicator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<Vec<AnalysisNote>>,
    pub producer: Producer,
    pub tlp: Tlp,
}

impl Incident {
    /// Whether this incident may be published on the bus (severity high or critical).
    #[must_use]
    pub fn is_forwarded(&self) -> bool {
        self.severity.is_forwarded()
    }
}
