//! Which canonical-model type a JSON object is, per the dispatch rule in the schema's
//! top-level description.

use serde_json::Value;

use super::IdKind;

/// `type` prefix of a [`RawRecord`](super::RawRecord).
pub const RAW_TYPE_PREFIX: &str = "com.github.sensai-0x0.sentinel.raw.";
/// `type` prefix of an [`IncidentMessage`](super::IncidentMessage).
pub const INCIDENT_TYPE_PREFIX: &str = "com.github.sensai-0x0.sentinel.incident.";

/// Why a JSON value has no canonical-model type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KindError {
    /// Matches no dispatch rule.
    #[error("not a canonical-model object")]
    NotCanonical,
    /// A `CloudEvents` envelope (`specversion`) whose `type` is neither a raw record nor an
    /// incident message: an error, not a guess.
    #[error("unknown envelope type")]
    UnknownEnvelopeType,
}

/// The type of a canonical-model object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ObjectKind {
    RawRecord,
    IncidentMessage,
    Event,
    DetectionFinding,
    IncidentFinding,
    Indicator,
    IncidentBundle,
    Entity,
    AnalysisNote,
    Scenario,
}

impl ObjectKind {
    pub const ALL: [Self; 10] = [
        Self::RawRecord,
        Self::IncidentMessage,
        Self::Event,
        Self::DetectionFinding,
        Self::IncidentFinding,
        Self::Indicator,
        Self::IncidentBundle,
        Self::Entity,
        Self::AnalysisNote,
        Self::Scenario,
    ];

    /// The schema `$defs` name to validate against.
    #[must_use]
    pub const fn schema_def(self) -> &'static str {
        match self {
            Self::RawRecord => "RawRecord",
            Self::IncidentMessage => "IncidentMessage",
            Self::Event => "ocsf.Event",
            Self::DetectionFinding => "ocsf.DetectionFinding",
            Self::IncidentFinding => "ocsf.IncidentFinding",
            Self::Indicator => "stix.Indicator",
            Self::IncidentBundle => "IncidentBundle",
            Self::Entity => "Entity",
            Self::AnalysisNote => "AnalysisNote",
            Self::Scenario => "Scenario",
        }
    }

    /// Dispatch, in the schema's order: `specversion` → `RawRecord` or `IncidentMessage` (by
    /// `type` prefix; any other `type` is [`KindError::UnknownEnvelopeType`]); `class_uid` →
    /// `DetectionFinding` (2004), `IncidentFinding` (2005) or `Event`; `type` = `indicator` →
    /// `Indicator`; `incident` + `udm_version` → `IncidentBundle`; `id` prefix `ent--` /
    /// `ana--` / `scn--` → `Entity` / `AnalysisNote` / `Scenario`.
    pub fn of(value: &Value) -> Result<Self, KindError> {
        let object = value.as_object().ok_or(KindError::NotCanonical)?;
        if object.contains_key("specversion") {
            let event_type = object.get("type").and_then(Value::as_str).unwrap_or("");
            return if event_type.starts_with(RAW_TYPE_PREFIX) {
                Ok(Self::RawRecord)
            } else if event_type.starts_with(INCIDENT_TYPE_PREFIX) {
                Ok(Self::IncidentMessage)
            } else {
                Err(KindError::UnknownEnvelopeType)
            };
        }
        if let Some(class) = object.get("class_uid") {
            return Ok(match class.as_u64() {
                Some(2004) => Self::DetectionFinding,
                Some(2005) => Self::IncidentFinding,
                _ => Self::Event,
            });
        }
        if object.get("type").and_then(Value::as_str) == Some("indicator") {
            return Ok(Self::Indicator);
        }
        if object.contains_key("incident") && object.contains_key("udm_version") {
            return Ok(Self::IncidentBundle);
        }
        match object
            .get("id")
            .and_then(Value::as_str)
            .and_then(IdKind::of)
        {
            Some(IdKind::Entity) => Ok(Self::Entity),
            Some(IdKind::Analysis) => Ok(Self::AnalysisNote),
            Some(IdKind::Scenario) => Ok(Self::Scenario),
            _ => Err(KindError::NotCanonical),
        }
    }

    /// The object's identifier: `id`, or `metadata.uid` for OCSF objects.
    #[must_use]
    pub fn id_of(self, value: &Value) -> Option<&str> {
        match self {
            Self::Event | Self::DetectionFinding | Self::IncidentFinding => {
                value.pointer("/metadata/uid")
            }
            _ => value.get("id"),
        }
        .and_then(Value::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dispatch_follows_schema_description() {
        let cases = [
            (
                json!({"specversion": "1.0", "type": "com.github.sensai-0x0.sentinel.raw.sysmon.v2"}),
                Ok(ObjectKind::RawRecord),
            ),
            (
                json!({"specversion": "1.0", "type": "com.github.sensai-0x0.sentinel.incident.analysed.v2"}),
                Ok(ObjectKind::IncidentMessage),
            ),
            (json!({"class_uid": 1007}), Ok(ObjectKind::Event)),
            (json!({"class_uid": 2004}), Ok(ObjectKind::DetectionFinding)),
            (json!({"class_uid": 2005}), Ok(ObjectKind::IncidentFinding)),
            (json!({"type": "indicator"}), Ok(ObjectKind::Indicator)),
            (
                json!({"incident": {}, "udm_version": "2"}),
                Ok(ObjectKind::IncidentBundle),
            ),
            (json!({"id": "ent--x"}), Ok(ObjectKind::Entity)),
            (json!({"id": "ana--x"}), Ok(ObjectKind::AnalysisNote)),
            (json!({"id": "scn--x"}), Ok(ObjectKind::Scenario)),
            (json!({"id": "evt--x"}), Err(KindError::NotCanonical)),
            (json!({"name": "package"}), Err(KindError::NotCanonical)),
            (json!([1, 2]), Err(KindError::NotCanonical)),
        ];
        for (value, expected) in cases {
            assert_eq!(ObjectKind::of(&value), expected, "{value}");
        }
    }

    #[test]
    fn unknown_envelope_types_are_errors_not_guesses() {
        for value in [
            json!({"specversion": "1.0"}),
            json!({"specversion": "1.0", "type": 5}),
            json!({"specversion": "1.0", "type": "com.example.other.v1"}),
            json!({"specversion": "1.0", "type": "com.github.sensai-0x0.sentinel.rawx"}),
            json!({"specversion": "1.0", "type": "com.github.sensai-0x0.sentinel.analysed.v2"}),
        ] {
            let e = ObjectKind::of(&value).unwrap_err();
            assert_eq!(e, KindError::UnknownEnvelopeType, "{value}");
            assert_eq!(e.to_string(), "unknown envelope type");
        }
    }

    #[test]
    fn ids_come_from_metadata_for_ocsf() {
        let v = json!({"class_uid": 1007, "metadata": {"uid": "evt--1"}, "id": "nope"});
        assert_eq!(ObjectKind::Event.id_of(&v), Some("evt--1"));
        assert_eq!(
            ObjectKind::Entity.id_of(&json!({"id": "ent--1"})),
            Some("ent--1")
        );
    }
}
