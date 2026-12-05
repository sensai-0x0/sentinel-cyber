//! Canonical data model, UDM v2: the Rust mirror of `schemas/udm/v2/udm.schema.json`
//! (ADR 0006), built on OCSF 1.10.0, STIX 2.1 and CloudEvents 1.0.
//!
//! The schema is the source of truth. Three layers:
//! - **Envelope** ([`RawRecord`], [`IncidentMessage`]): CloudEvents 1.0, closed.
//! - **Records** ([`OcsfEvent`], [`DetectionFinding`], [`IncidentFinding`] and the
//!   [`ocsf`] profile objects): OCSF objects are *open*, so unknown attributes are kept in
//!   flattened `extra` maps and written back unchanged.
//! - **Sentinel bundle** ([`IncidentBundle`], [`Entity`], [`TechniqueStep`],
//!   [`AnalysisNote`], [`Scenario`]): closed, unknown fields rejected. Intel is STIX 2.1
//!   ([`Indicator`], open).
//!
//! Absent optional fields stay absent, so parse → serialise is lossless (JSON value
//! equality); `tests/udm_contract.rs` checks that against every example and scenario file
//! and validates the output against the schema. Some constraints are enforced by types (IDs,
//! technique and tactic IDs, UTC timestamps, versions, class and category UIDs, severity
//! IDs); the rest by schema validation in `sentinel-eval`. Referential integrity is
//! [`integrity`]'s job; [`ObjectKind`] implements the schema's dispatch rule.

mod analysis;
mod bounded;
mod bundle;
mod cloudevents;
mod detection_loop;
mod entity;
mod events;
mod findings;
mod id;
mod kind;
mod primitives;
mod scenario;
mod stix;

pub mod ids;
pub mod integrity;
pub mod ocsf;

pub use analysis::{
    AnalysisNote, Analyst, AnalystKind, Claim, HuntLanguage, HuntQuery, MAX_QUERY_PROPERTIES,
    QueryBody,
};
pub use bounded::{
    ActivityId, ActivityIdError, BoundedString, BoundedVec, BoundsError, DnsActivityId,
    DnsActivityIdError, Labels, LabelsError, ModelId, NonEmpty, NonEmptyString, SafeToken,
    TokenError,
};
pub use bundle::{IncidentBundle, TechniqueStep};
pub use cloudevents::{
    CE_TYPE_PREFIX, DataContentType, IncidentMessage, IncidentMessageType, RawEventType,
    RawEventTypeError, RawRecord, RawRecordTypeMismatch,
};
pub use detection_loop::DetectionLoop;
pub use entity::{
    Criticality, Entity, EntityType, OBSERVABLE_TYPES, ObservableTypeRow, ResolutionKey,
    entity_type_of_observable,
};
pub use events::{
    ApiActivity, Authentication, BaseEvent, DatastoreActivity, DnsActivity, FileActivity,
    FileHostingActivity, HttpActivity, NetworkActivity, OcsfEvent, ProcessActivity, SmbActivity,
    WindowsServiceActivity,
};
pub use findings::{DetectionFinding, IncidentFinding};
pub use id::{
    AnalysisId, BaseTechniqueId, EntityId, EventId, EvidenceRef, FindingId, IdError, IdKind,
    IncidentId, LogId, MitigationId, ScenarioId, StixIndicatorId, SubTechniqueId, TacticId,
    TechniqueId,
};
pub use integrity::{IntegrityViolation, ViolationCode, check_integrity, check_wire};
pub use kind::{INCIDENT_TYPE_PREFIX, KindError, ObjectKind, RAW_TYPE_PREFIX};
pub use primitives::{
    Confidence, ConfidenceError, ConstInt, ForwardedSeverityId, IndicatorType, JsonContentType,
    ORIGIN_LABEL_PREFIX, ObjectOrString, OcsfVersion, Origin, Producer, SentinelSeverityId,
    SentinelSeverityIdError, SeverityId, SeverityIdError, SourceType, SourceTypeError, SpecVersion,
    StixSpecVersion, Timestamp, TimestampError, Tlp, TraceParent, TraceParentError, UdmVersion,
};
pub use scenario::{
    BenignRef, ExpectedIncident, Scenario, ScenarioFiles, ScenarioKind, ScenarioOrigin,
};
pub use stix::{Indicator, KillChainPhase};

/// Version of the canonical model: the `udm_version` field and the `x-udm-version` bus
/// header. A breaking change adds `schemas/udm/v<N+1>/` beside the old one.
pub const UDM_VERSION: &str = "2";

/// The pinned OCSF version: every OCSF object's `metadata.version`.
pub const OCSF_VERSION: &str = "1.10.0";
