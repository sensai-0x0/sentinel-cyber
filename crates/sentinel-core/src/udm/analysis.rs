//! Output of the analysis layer (deterministic or agentic) about one incident (ADR 0004).

use serde::{Deserialize, Serialize};

use super::{
    AnalysisId, Confidence, EvidenceRef, IncidentId, ObjectOrString, SeverityId, TechniqueId,
    Timestamp, UdmVersion,
};

/// Whether an analyst is deterministic code or an LLM agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnalystKind {
    Deterministic,
    Agent,
}

/// Who wrote an [`AnalysisNote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Analyst {
    pub kind: AnalystKind,
    pub name: String,
    pub version: String,
    /// Model identifier when `kind` is `agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// A statement backed by objects inside the incident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub statement: String,
    pub evidence_refs: Vec<EvidenceRef>,
    pub confidence: Confidence,
}

/// Query language of a proposed hunt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum HuntLanguage {
    OpensearchDsl,
    Ppl,
    Sigma,
    OcsfFilter,
}

/// A proposed hunt. Never executed automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HuntQuery {
    pub purpose: String,
    pub language: HuntLanguage,
    pub query: ObjectOrString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_technique: Option<TechniqueId>,
}

/// Analysis of one incident. May raise severity, add techniques or propose hunts; may never
/// lower severity or remove members.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisNote {
    pub id: AnalysisId,
    pub udm_version: UdmVersion,
    pub incident_ref: IncidentId,
    pub analyst: Analyst,
    pub created_at: Timestamp,
    pub summary: String,
    pub claims: Vec<Claim>,
    /// Only honoured if at least the incident's current severity (raise-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_proposal_id: Option<SeverityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technique_proposals: Option<Vec<TechniqueId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hunt_queries: Option<Vec<HuntQuery>>,
}
