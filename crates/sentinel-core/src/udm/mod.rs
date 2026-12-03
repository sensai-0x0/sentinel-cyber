//! Unified data model (UDM) v1: Rust mirror of `schemas/udm/v1/udm.schema.json` (ADR 0003).
//!
//! The schema is the source of truth. Every type rejects unknown fields and omits absent
//! optional fields, so parse → serialise round-trips exactly; `tests/udm_contract.rs` checks
//! that against every example and scenario file, and validates the output against the schema.
//!
//! Some schema constraints are enforced by types here (ID formats, technique IDs, UTC
//! timestamps, confidence range, forwarded severities, `udm_version`); the rest (string
//! patterns and lengths, `minItems`) are enforced by schema validation in `sentinel-eval`.
//! Referential integrity is [`integrity`]'s job.

mod analysis;
mod entity;
mod event;
mod finding;
mod id;
mod incident;
mod indicator;
mod log;
mod primitives;
mod scenario;

pub mod ids;
pub mod integrity;

pub use analysis::{AnalysisNote, Analyst, AnalystKind, Claim, HuntLanguage, HuntQuery};
pub use entity::{Criticality, Entity, EntityLink, EntityRole, EntityType};
pub use event::{Event, EventCategory, EventOutcome, EventTriage};
pub use finding::{Finding, FingerprintLayer, FingerprintRef};
pub use id::{
    AnalysisId, EntityId, EventId, EvidenceRef, FindingId, IdError, IdKind, IncidentId,
    IndicatorId, LogId, ScenarioId, TechniqueId,
};
pub use incident::{Incident, TechniqueStep};
pub use indicator::Indicator;
pub use integrity::{IntegrityViolation, ViolationCode, check_integrity, check_wire};
pub use log::{LogEvent, LogFormat, LogSource};
pub use primitives::{
    Confidence, ConfidenceError, ForwardedSeverity, ObjectOrString, Origin, Producer, Timestamp,
    TimestampError, Tlp, UdmVersion,
};
pub use scenario::{ExpectedIncident, Scenario, ScenarioFiles, ScenarioKind, ScenarioOrigin};

/// Version of the unified data model; the `udm_version` field and the `x-udm-version` bus
/// header. A breaking change adds `schemas/udm/v<N+1>/` beside the old one.
pub const UDM_VERSION: &str = "1";
