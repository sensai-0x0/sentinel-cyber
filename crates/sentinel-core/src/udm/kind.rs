//! Which canonical-model type a JSON object is, per the dispatch rule in the schema's
//! top-level description.

use serde_json::Value;

use super::IdKind;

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
    /// `type`); `class_uid` → `DetectionFinding` (2004), `IncidentFinding` (2005) or `Event`;
    /// `type` = `indicator` → `Indicator`; `incident` + `udm_version` → `IncidentBundle`;
    /// `id` prefix `ent--` / `ana--` / `scn--` → `Entity` / `AnalysisNote` / `Scenario`.
    ///
    /// `None`: not a canonical-model object.
    #[must_use]
    pub fn of(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        if object.contains_key("specversion") {
            let incident = object
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("com.github.sensai-0x0.sentinel.incident."));
            return Some(if incident {
                Self::IncidentMessage
            } else {
                Self::RawRecord
            });
        }
        if let Some(class) = object.get("class_uid") {
            return Some(match class.as_u64() {
                Some(2004) => Self::DetectionFinding,
                Some(2005) => Self::IncidentFinding,
                _ => Self::Event,
            });
        }
        if object.get("type").and_then(Value::as_str) == Some("indicator") {
            return Some(Self::Indicator);
        }
        if object.contains_key("incident") && object.contains_key("udm_version") {
            return Some(Self::IncidentBundle);
        }
        match object
            .get("id")
            .and_then(Value::as_str)
            .and_then(IdKind::of)
        {
            Some(IdKind::Entity) => Some(Self::Entity),
            Some(IdKind::Analysis) => Some(Self::AnalysisNote),
            Some(IdKind::Scenario) => Some(Self::Scenario),
            _ => None,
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
                Some(ObjectKind::RawRecord),
            ),
            (
                json!({"specversion": "1.0", "type": "com.github.sensai-0x0.sentinel.incident.analysed.v2"}),
                Some(ObjectKind::IncidentMessage),
            ),
            (json!({"specversion": "1.0"}), Some(ObjectKind::RawRecord)),
            (json!({"class_uid": 1007}), Some(ObjectKind::Event)),
            (
                json!({"class_uid": 2004}),
                Some(ObjectKind::DetectionFinding),
            ),
            (
                json!({"class_uid": 2005}),
                Some(ObjectKind::IncidentFinding),
            ),
            (json!({"type": "indicator"}), Some(ObjectKind::Indicator)),
            (
                json!({"incident": {}, "udm_version": "2"}),
                Some(ObjectKind::IncidentBundle),
            ),
            (json!({"id": "ent--x"}), Some(ObjectKind::Entity)),
            (json!({"id": "ana--x"}), Some(ObjectKind::AnalysisNote)),
            (json!({"id": "scn--x"}), Some(ObjectKind::Scenario)),
            (json!({"id": "evt--x"}), None),
            (json!({"name": "package"}), None),
            (json!([1, 2]), None),
        ];
        for (value, expected) in cases {
            assert_eq!(ObjectKind::of(&value), expected, "{value}");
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
