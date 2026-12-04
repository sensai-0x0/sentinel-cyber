//! Output of the analysis layer (deterministic or agentic) about one incident (ADR 0004).

use serde::{Deserialize, Serialize};

use serde::Serializer;
use serde::de::{self, Deserializer};
use serde_json::{Map, Value};

use super::detection_loop::deserialize_note_loop;
use super::{
    AnalysisId, BoundedString, BoundedVec, Confidence, DetectionLoop, EvidenceRef, IncidentId,
    ModelId, SafeToken, SeverityId, TechniqueId, Timestamp, UdmVersion,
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
    pub name: SafeToken,
    pub version: SafeToken,
    /// Model identifier when `kind` is `agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelId>,
}

/// A statement backed by objects inside the incident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    /// 1 to 2000 characters.
    pub statement: BoundedString<1, 2000>,
    /// 1 to 100 references.
    pub evidence_refs: BoundedVec<EvidenceRef, 1, 100>,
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
    /// 1 to 1000 characters.
    pub purpose: BoundedString<1, 1000>,
    pub language: HuntLanguage,
    pub query: QueryBody,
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
    /// 1 to 4000 characters.
    pub summary: BoundedString<1, 4000>,
    /// At most 50.
    pub claims: BoundedVec<Claim, 0, 50>,
    /// Only honoured if at least the incident's current severity (raise-only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_proposal_id: Option<SeverityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub technique_proposals: Option<Vec<TechniqueId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// At most 20.
    pub hunt_queries: Option<BoundedVec<HuntQuery, 0, 20>>,
    /// The loop that produced the note (ADR 0010): inner or middle only. Parsing refuses `outer`,
    /// because the outer loop never annotates an incident.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_note_loop"
    )]
    pub detection_loop: Option<DetectionLoop>,
}

/// A hunt query body: query text (1 to 8000 characters) or a structured query (at most 64
/// top-level properties).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryBody {
    Text(BoundedString<1, 8000>),
    Object(Map<String, Value>),
}

/// Most top-level properties a structured hunt query may have.
pub const MAX_QUERY_PROPERTIES: usize = 64;

impl Serialize for QueryBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Text(text) => text.serialize(serializer),
            Self::Object(object) => object.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for QueryBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(text) => BoundedString::try_from(text)
                .map(Self::Text)
                .map_err(de::Error::custom),
            Value::Object(object) if object.len() <= MAX_QUERY_PROPERTIES => {
                Ok(Self::Object(object))
            }
            Value::Object(_) => Err(de::Error::custom(
                "a structured hunt query has at most 64 properties",
            )),
            _ => Err(de::Error::custom("a hunt query is a string or an object")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOTE: &str = include_str!("../../../../schemas/udm/v2/examples/analysis-note.json");

    fn note() -> Value {
        serde_json::from_str(NOTE).unwrap()
    }

    fn parses(v: &Value) -> bool {
        serde_json::from_value::<AnalysisNote>(v.clone()).is_ok()
    }

    #[test]
    fn analyst_fields_are_tokens() {
        assert!(parses(&note()));
        for (field, bad) in [
            ("name", "triage floor"),
            ("name", "-x"),
            ("version", "1.0\n"),
            ("model", "model with spaces"),
        ] {
            let mut v = note();
            v["analyst"][field] = json!(bad);
            assert!(!parses(&v), "{field}={bad:?}");
        }
    }

    #[test]
    fn sizes_are_bounded() {
        let mut v = note();
        v["summary"] = json!("s".repeat(4001));
        assert!(!parses(&v));
        v["summary"] = json!("é".repeat(4000));
        assert!(parses(&v), "4000 characters is allowed, whatever the bytes");

        let mut v = note();
        let claim = v["claims"][0].clone();
        v["claims"] = json!(vec![claim.clone(); 51]);
        assert!(!parses(&v));
        v["claims"] = json!(vec![claim.clone(); 50]);
        assert!(parses(&v));

        let mut v = note();
        v["claims"][0]["statement"] = json!("x".repeat(2001));
        assert!(!parses(&v));
        let mut v = note();
        let r = v["claims"][0]["evidence_refs"][0].clone();
        v["claims"][0]["evidence_refs"] = json!(vec![r; 101]);
        assert!(!parses(&v));
    }

    #[test]
    fn hunt_queries_are_bounded() {
        let query = |q: Value| json!({"purpose": "p", "language": "ppl", "query": q});
        let ok = |q: Value| serde_json::from_value::<HuntQuery>(query(q)).is_ok();
        assert!(ok(json!("source=x")));
        assert!(ok(json!({"query": {"match_all": {}}})));
        assert!(!ok(json!("")));
        assert!(!ok(json!("q".repeat(8001))));
        let wide: Map<String, Value> = (0..65).map(|i| (format!("k{i}"), json!(i))).collect();
        assert!(!ok(Value::Object(wide)));
        assert!(!ok(json!(5)));
        let mut h = query(json!("x"));
        h["purpose"] = json!("p".repeat(1001));
        assert!(serde_json::from_value::<HuntQuery>(h).is_err());

        let mut v = note();
        v["hunt_queries"] = json!(vec![query(json!("x")); 21]);
        assert!(!parses(&v));
    }
}
