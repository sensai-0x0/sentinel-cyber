//! OCSF 1.10.0 profile objects (ADR 0006, layer 2).
//!
//! OCSF objects are open in the schema for forward compatibility, so every struct here keeps
//! attributes it does not model in a flattened `extra` map and writes them back unchanged.
//! Parse → serialise is lossless (JSON value equality). Absent optional attributes stay absent.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{
    BaseTechniqueId, EventId, FindingId, Labels, LogId, MitigationId, NonEmpty, NonEmptyString,
    OcsfVersion, SeverityId, StixIndicatorId, SubTechniqueId, TacticId, TechniqueId,
};

/// Attributes an OCSF object carries that this mirror does not model. Kept verbatim.
pub type Extra = Map<String, Value>;

/// `product`: the producer of an event or finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Product {
    pub name: String,
    pub vendor_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `metadata`, with the Sentinel profile: `uid` is the deterministic ID (`U`: [`EventId`],
/// [`FindingId`] or [`IncidentId`](super::IncidentId)), `labels` carries `origin:<value>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metadata<U> {
    pub version: OcsfVersion,
    pub product: Product,
    pub uid: U,
    /// The [`RawRecord`](super::RawRecord) this was normalised from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_event_uid: Option<LogId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_uid: Option<String>,
    /// Source index or stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_name: Option<String>,
    /// Source type key, e.g. `sysmon`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_provider: Option<String>,
    /// The source's native event code, e.g. `4624`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_code: Option<String>,
    pub labels: Labels,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processed_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged_time: Option<u64>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl<U> Metadata<U> {
    /// Every `origin:*` label.
    pub fn origin_labels(&self) -> impl Iterator<Item = &str> {
        self.labels.origin_labels()
    }
}

/// `os`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Os {
    pub name: String,
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `device`: the host an event was observed on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `user`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct User {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_id: Option<i64>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `fingerprint`: a file hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub algorithm_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    pub value: String,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `file`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct File {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashes: Option<Vec<Fingerprint>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `process`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Process {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process: Option<Box<Process>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `actor`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Actor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `network_endpoint`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkEndpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `network_connection_info`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_num: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `observable`. Sentinel profile: `name` is the attribute path (e.g. `actor.user`) and
/// `value` the normalised entity key, so every observable resolves to an
/// [`Entity`](super::Entity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observable {
    pub name: NonEmptyString,
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    pub value: NonEmptyString,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `tactic` (MITRE ATT&CK or ATLAS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tactic {
    pub uid: TacticId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_url: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `technique` (MITRE ATT&CK or ATLAS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Technique {
    pub uid: BaseTechniqueId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_url: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// OCSF `sub_technique`: `uid` has a sub-technique part (`T1003.001`, `AML.T0051.001`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubTechnique {
    pub uid: SubTechniqueId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_url: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `mitigation` (MITRE ATT&CK `M1040` or ATLAS `AML.M0020`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mitigation {
    pub uid: MitigationId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_url: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `attack`: one ATT&CK or ATLAS mapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attack {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactic: Option<Tactic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tactics: Option<Vec<Tactic>>,
    pub technique: Technique,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_technique: Option<SubTechnique>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitigation: Option<Mitigation>,
    /// Matrix version: ATT&CK (e.g. `20.1`) or ATLAS (e.g. `2026.11`).
    pub version: String,
    #[serde(flatten)]
    pub extra: Extra,
}

impl Attack {
    /// The technique this mapping names: `sub_technique.uid` if present, else `technique.uid`.
    #[must_use]
    pub fn technique_id(&self) -> TechniqueId {
        match &self.sub_technique {
            Some(sub) => sub.uid.clone().into(),
            None => self.technique.uid.clone().into(),
        }
    }
}

/// `analytic`. Sentinel profile: `uid` = fingerprint ID, `version` = fingerprint version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Analytic {
    pub uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `related_event`: an event a finding was made from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedEvent {
    pub uid: EventId,
    pub type_uid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity_id: Option<SeverityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attacks: Option<Vec<Attack>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `finding_info`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingInfo {
    pub uid: FindingId,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analytic: Option<Analytic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attacks: Option<Vec<Attack>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_events: Option<Vec<RelatedEvent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_time: Option<u64>,
    #[serde(flatten)]
    pub extra: Extra,
}

impl FindingInfo {
    /// `attacks`, empty when absent.
    #[must_use]
    pub fn attacks(&self) -> &[Attack] {
        self.attacks.as_deref().unwrap_or_default()
    }

    /// `related_events`, empty when absent.
    #[must_use]
    pub fn related_events(&self) -> &[RelatedEvent] {
        self.related_events.as_deref().unwrap_or_default()
    }
}

/// `finding_info` of a [`DetectionFinding`](super::DetectionFinding): the profile requires
/// the analytic (the fingerprint), at least one attack and at least one related event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionFindingInfo {
    /// The finding's own ID (equals `metadata.uid`).
    pub uid: FindingId,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    pub analytic: Analytic,
    pub attacks: NonEmpty<Attack>,
    pub related_events: NonEmpty<RelatedEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_time: Option<u64>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `osint` (OSINT profile). Sentinel profile: `uid` = the STIX indicator that matched.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Osint {
    pub uid: StixIndicatorId,
    pub type_id: i64,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_url: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `win_service` (Windows extension).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WinService {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_start_type_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_start_name: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_attributes_are_kept() {
        let v = json!({
            "uid": "T1003",
            "name": "OS Credential Dumping",
            "future_attr": {"nested": [1, 2]},
        });
        let t: Technique = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(t.extra.len(), 1);
        assert_eq!(serde_json::to_value(&t).unwrap(), v);
    }

    #[test]
    fn attack_with_mitigation_round_trips() {
        let v = json!({
            "technique": {"uid": "AML.T0051", "name": "LLM Prompt Injection"},
            "sub_technique": {"uid": "AML.T0051.001", "name": "Indirect"},
            "tactic": {"uid": "AML.TA0005", "name": "Execution"},
            "mitigation": {"uid": "AML.M0020", "name": "Generative AI Guardrails",
                           "src_url": "https://atlas.mitre.org/mitigations/AML.M0020"},
            "version": "2026.11",
        });
        let a: Attack = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(a.technique_id().as_str(), "AML.T0051.001");
        assert!(a.technique_id().is_atlas());
        assert_eq!(a.mitigation.as_ref().unwrap().uid.as_str(), "AML.M0020");
        assert_eq!(serde_json::to_value(&a).unwrap(), v);

        let attack_mitigation = json!({
            "technique": {"uid": "T1003"},
            "mitigation": {"uid": "M1040", "name": "Behavior Prevention on Endpoint"},
            "version": "20.1",
        });
        let a: Attack = serde_json::from_value(attack_mitigation.clone()).unwrap();
        assert_eq!(a.technique_id().as_str(), "T1003");
        assert_eq!(serde_json::to_value(&a).unwrap(), attack_mitigation);
    }

    #[test]
    fn malformed_technique_ids_are_rejected_in_attacks() {
        for bad in ["AML.T51", "aml.T0051", "XAML.T0051", "T1059.001"] {
            let v = json!({"technique": {"uid": bad}, "version": "1"});
            assert!(serde_json::from_value::<Attack>(v).is_err(), "{bad}");
        }
        let sub = json!({"technique": {"uid": "T1059"}, "sub_technique": {"uid": "T1059"}, "version": "1"});
        assert!(serde_json::from_value::<Attack>(sub).is_err());
        let mitigation = json!({"technique": {"uid": "T1059"}, "mitigation": {"uid": "aml.M0020"}, "version": "1"});
        assert!(serde_json::from_value::<Attack>(mitigation).is_err());
    }

    #[test]
    fn observables_need_a_name_and_a_value() {
        let ok = json!({"name": "device.hostname", "type_id": 1, "value": "ws042.corp.example"});
        assert!(serde_json::from_value::<Observable>(ok).is_ok());
        for bad in [
            json!({"name": "", "type_id": 1, "value": "x"}),
            json!({"name": "a", "type_id": 1, "value": ""}),
        ] {
            assert!(serde_json::from_value::<Observable>(bad).is_err());
        }
    }
}
