//! Normalised events.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{EntityLink, EventId, LogId, Origin, Producer, Timestamp, UdmVersion};
use crate::Severity;

/// ECS-style event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventCategory {
    Api,
    Authentication,
    Configuration,
    Database,
    Driver,
    Email,
    File,
    Host,
    Iam,
    IntrusionDetection,
    Library,
    Malware,
    Network,
    Package,
    Process,
    Registry,
    Session,
    Threat,
    Vulnerability,
    Web,
}

/// ECS `event.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventOutcome {
    Success,
    Failure,
    Unknown,
}

/// Triage result on a processed event. Member events of an incident keep their own severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventTriage {
    pub severity: Severity,
    pub reasons: Vec<String>,
}

/// A normalised event. Its ID is UUIDv5 of `event:<log id>` (or `event:<source>/<native id>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: EventId,
    pub udm_version: UdmVersion,
    pub origin: Origin,
    pub timestamp: Timestamp,
    pub category: EventCategory,
    /// ECS `event.action`, e.g. `process-start`.
    pub action: String,
    pub outcome: EventOutcome,
    /// Every entity this event involves. Must resolve wherever the event travels.
    pub entities: Vec<EntityLink>,
    /// ECS-shaped detail. Attacker-controlled content: data, never instructions.
    pub attributes: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_log: Option<LogId>,
    pub producer: Producer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage: Option<EventTriage>,
}
