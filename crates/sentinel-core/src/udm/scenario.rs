//! Ground truth for one synthetic dataset; drives the test harness.

use serde::{Deserialize, Serialize};

use super::{EntityId, EventId, ForwardedSeverity, LogId, ScenarioId, TechniqueId, UdmVersion};

/// Scenarios are synthetic by definition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScenarioOrigin {
    #[default]
    Synthetic,
}

/// What a scenario contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScenarioKind {
    Attack,
    Benign,
    Mixed,
    Adversarial,
}

/// Relative paths (from the scenario directory) to the scenario's NDJSON files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFiles {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicators: Option<String>,
}

/// One incident the pipeline is expected to produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedIncident {
    pub label: String,
    pub min_severity: ForwardedSeverity,
    /// Every one must appear in the matched incident's chain.
    pub techniques: Vec<TechniqueId>,
    /// If true, `techniques` must appear in this relative order in the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_refs: Option<Vec<EventId>>,
    /// Alternative to `event_refs`; resolved through `Event.source_log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_refs: Option<Vec<LogId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_refs: Option<Vec<EntityId>>,
}

impl ExpectedIncident {
    /// `ordered`, with the schema default (`false`) applied.
    #[must_use]
    pub fn is_ordered(&self) -> bool {
        self.ordered.unwrap_or(false)
    }
}

/// Ground truth for one synthetic dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: ScenarioId,
    pub udm_version: UdmVersion,
    pub origin: ScenarioOrigin,
    pub name: String,
    pub description: String,
    pub kind: ScenarioKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// ATT&CK version the labels target, e.g. `20.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attack_version: Option<String>,
    pub files: ScenarioFiles,
    pub expected_incidents: Vec<ExpectedIncident>,
    /// Events that must not be a member of any forwarded incident.
    pub benign_event_refs: Vec<EventId>,
}
