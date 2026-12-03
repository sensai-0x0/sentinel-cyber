//! Ground truth for one synthetic dataset; drives the test harness. Restricted (ADR 0005):
//! never an input to the system under test.

use std::fmt;

use serde::{Deserialize, Serialize, Serializer};

use super::{
    EntityId, EventId, ForwardedSeverityId, IdError, IdKind, LogId, OcsfVersion, ScenarioId,
    TechniqueId, UdmVersion,
};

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
    /// [`RawRecord`](super::RawRecord)s (CloudEvents, source-native `data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// OCSF events: the expected normalisation of `raw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<String>,
    /// STIX 2.1 indicators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indicators: Option<String>,
}

/// One incident the pipeline is expected to produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedIncident {
    pub label: String,
    pub min_severity_id: ForwardedSeverityId,
    /// Every one must appear in the matched incident's chain.
    pub techniques: Vec<TechniqueId>,
    /// If true, `techniques` must appear in this relative order in the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_refs: Option<Vec<EventId>>,
    /// Alternative to `event_refs`; resolved to events with
    /// [`event_id_from_log`](super::ids::event_id_from_log).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_refs: Option<Vec<LogId>>,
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

/// An event or a raw record that must never be a member of a forwarded incident.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub enum BenignRef {
    Event(EventId),
    Raw(LogId),
}

impl BenignRef {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Event(id) => id.as_str(),
            Self::Raw(id) => id.as_str(),
        }
    }

    /// The event this reference denotes: itself, or the event normalised from the raw record.
    #[must_use]
    pub fn event_id(&self) -> EventId {
        match self {
            Self::Event(id) => id.clone(),
            Self::Raw(id) => super::ids::event_id_from_log(id),
        }
    }
}

impl TryFrom<String> for BenignRef {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match IdKind::of(&value) {
            Some(IdKind::Log) => LogId::try_from(value).map(Self::Raw),
            _ => EventId::try_from(value).map(Self::Event),
        }
    }
}

impl fmt::Display for BenignRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for BenignRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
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
    pub attack_version: String,
    /// MITRE ATLAS release the scenario's `AML.*` techniques target, e.g. `2026.11`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atlas_version: Option<String>,
    pub ocsf_version: OcsfVersion,
    pub files: ScenarioFiles,
    pub expected_incidents: Vec<ExpectedIncident>,
    /// Events (or raw records) that must not be a member of any forwarded incident.
    pub benign_refs: Vec<BenignRef>,
}
