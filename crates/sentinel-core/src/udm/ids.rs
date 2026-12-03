//! Deterministic identifiers (ADR 0003, ADR 0006): UUIDv5 under the Sentinel namespace.
//!
//! Byte-identical to `scripts/synthetic/udm_ids.py` (same function names, same names fed
//! to UUIDv5, same key normalisation), so synthetic data, the pipeline and the harness agree
//! without coordination. The tests pin IDs taken from `schemas/udm/v2/examples/` and values
//! computed by the Python module.

use uuid::Uuid;

use super::{
    AnalysisId, EntityId, EntityType, EventId, FindingId, IncidentId, LogId, ScenarioId,
    StixIndicatorId,
};

/// The Sentinel UUIDv5 namespace, `3319c3fd-aef2-48eb-aabd-2815186ad8d4`.
pub const NAMESPACE: Uuid = Uuid::from_u128(0x3319_c3fd_aef2_48eb_aabd_2815_186a_d8d4);

fn v5(name: &str) -> Uuid {
    Uuid::new_v5(&NAMESPACE, name.as_bytes())
}

/// Python's `str.isspace()`: Unicode `White_Space` plus the four ASCII information
/// separators U+001C..U+001F, which Python strips and Rust's `str::trim` does not.
pub(crate) fn is_python_whitespace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python's `str.strip()`.
pub(crate) fn python_strip(s: &str) -> &str {
    s.trim_matches(is_python_whitespace)
}

/// Normalise a natural key so the same thing always gets the same ID.
///
/// Hosts, domains, email addresses, users, URLs and files (sha256 hex, or a path when no
/// hash is known) are trimmed and lower-cased; every other type is only trimmed.
#[must_use]
pub fn normalise_key(entity_type: EntityType, key: &str) -> String {
    let key = python_strip(key);
    match entity_type {
        EntityType::Host
        | EntityType::Domain
        | EntityType::EmailAddress
        | EntityType::User
        | EntityType::Url
        | EntityType::File => key.to_lowercase(),
        EntityType::Process
        | EntityType::Ip
        | EntityType::CloudResource
        | EntityType::RegistryKey
        | EntityType::Service => key.to_owned(),
    }
}

/// `entity:<type>:<normalised key>`.
#[must_use]
pub fn entity_id(entity_type: EntityType, key: &str) -> EntityId {
    EntityId::from_uuid(v5(&format!(
        "entity:{}:{}",
        entity_type.as_str(),
        normalise_key(entity_type, key)
    )))
}

/// `log:<index>/<document_id>`.
#[must_use]
pub fn log_id(index: &str, document_id: &str) -> LogId {
    LogId::from_uuid(v5(&format!("log:{index}/{document_id}")))
}

/// `event:<log id>`, for an event normalised from a raw log.
#[must_use]
pub fn event_id_from_log(log: &LogId) -> EventId {
    EventId::from_uuid(v5(&format!("event:{log}")))
}

/// `event:<source>/<native id>`, for internal events that have no raw log.
#[must_use]
pub fn event_id_native(source: &str, native_id: &str) -> EventId {
    EventId::from_uuid(v5(&format!("event:{source}/{native_id}")))
}

/// `finding:<fingerprint id>@<version>:<sorted event ids joined by ,>`.
#[must_use]
pub fn finding_id(fingerprint_id: &str, version: u32, event_ids: &[EventId]) -> FindingId {
    let mut sorted: Vec<&str> = event_ids.iter().map(EventId::as_str).collect();
    // Byte order of UTF-8 equals Python's code-point order for `sorted()`.
    sorted.sort_unstable();
    FindingId::from_uuid(v5(&format!(
        "finding:{fingerprint_id}@{version}:{}",
        sorted.join(",")
    )))
}

/// `incident:<seed finding id>`: the first finding that opened the incident.
#[must_use]
pub fn incident_id(seed_finding: &FindingId) -> IncidentId {
    IncidentId::from_uuid(v5(&format!("incident:{seed_finding}")))
}

/// `indicator--<uuid5 of indicator:<observable type>:<normalised value>>`: the STIX 2.1
/// indicator ID for an atomic observable.
#[must_use]
pub fn stix_indicator_id(observable_type: EntityType, value: &str) -> StixIndicatorId {
    StixIndicatorId::from_uuid(v5(&format!(
        "indicator:{}:{}",
        observable_type.as_str(),
        normalise_key(observable_type, value)
    )))
}

/// `scenario:<name>`.
#[must_use]
pub fn scenario_id(name: &str) -> ScenarioId {
    ScenarioId::from_uuid(v5(&format!("scenario:{name}")))
}

/// `analysis:<incident id>:<analyst>:<seq>`.
#[must_use]
pub fn analysis_id(incident: &IncidentId, analyst: &str, seq: u64) -> AnalysisId {
    AnalysisId::from_uuid(v5(&format!("analysis:{incident}:{analyst}:{seq}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udm::{AnalysisNote, Entity, IncidentBundle, Indicator, RawRecord, Scenario};

    const ENTITY: &str = include_str!("../../../../schemas/udm/v2/examples/entity.json");
    const RAW: &str = include_str!("../../../../schemas/udm/v2/examples/raw-record.json");
    const EVENT: &str =
        include_str!("../../../../schemas/udm/v2/examples/event-process-launch.json");
    const BUNDLE: &str = include_str!("../../../../schemas/udm/v2/examples/incident-bundle.json");
    const INDICATOR: &str = include_str!("../../../../schemas/udm/v2/examples/stix-indicator.json");
    const SCENARIO: &str = include_str!("../../../../schemas/udm/v2/examples/scenario.json");
    const ANALYSIS: &str = include_str!("../../../../schemas/udm/v2/examples/analysis-note.json");

    #[test]
    fn namespace_matches_python() {
        assert_eq!(
            NAMESPACE.to_string(),
            "3319c3fd-aef2-48eb-aabd-2815186ad8d4"
        );
    }

    #[test]
    fn entity_id_matches_example() {
        let entity: Entity = serde_json::from_str(ENTITY).unwrap();
        assert_eq!(entity_id(EntityType::Host, "dc01.corp.example"), entity.id);
        assert_eq!(entity_id(entity.entity_type, &entity.key), entity.id);
        // Normalisation: surrounding whitespace and case do not change a host's identity.
        assert_eq!(
            entity_id(EntityType::Host, "  DC01.corp.EXAMPLE "),
            entity.id
        );
    }

    #[test]
    fn every_bundle_entity_id_derives_from_its_key() {
        let bundle: IncidentBundle = serde_json::from_str(BUNDLE).unwrap();
        for entity in &bundle.entities {
            assert_eq!(
                entity_id(entity.entity_type, &entity.key),
                entity.id,
                "{}",
                entity.key
            );
        }
    }

    #[test]
    fn log_and_event_ids_match_examples() {
        let raw: RawRecord = serde_json::from_str(RAW).unwrap();
        let (index, doc) = raw.subject.split_once('/').unwrap();
        assert_eq!(log_id(index, doc), raw.id);
        let event: crate::udm::OcsfEvent = serde_json::from_str(EVENT).unwrap();
        let metadata = &event.base().metadata;
        assert_eq!(metadata.original_event_uid.as_ref(), Some(&raw.id));
        assert_eq!(event_id_from_log(&raw.id), metadata.uid);
    }

    #[test]
    fn finding_and_incident_ids_match_bundle() {
        let bundle: IncidentBundle = serde_json::from_str(BUNDLE).unwrap();
        for finding in &bundle.findings {
            let info = &finding.finding_info;
            let analytic = info.analytic.as_ref().unwrap();
            let version: u32 = analytic.version.as_deref().unwrap().parse().unwrap();
            let events: Vec<EventId> = info
                .related_events()
                .iter()
                .map(|r| r.uid.clone())
                .collect();
            assert_eq!(
                finding_id(&analytic.uid, version, &events),
                finding.uid().clone()
            );
            let reversed: Vec<EventId> = events.iter().rev().cloned().collect();
            assert_eq!(
                finding_id(&analytic.uid, version, &reversed),
                finding.uid().clone()
            );
        }
        assert_eq!(incident_id(bundle.findings[0].uid()), bundle.id);
    }

    #[test]
    fn indicator_scenario_and_analysis_ids_match_examples() {
        let indicator: Indicator = serde_json::from_str(INDICATOR).unwrap();
        assert_eq!(
            stix_indicator_id(EntityType::Ip, "203.0.113.50"),
            indicator.id
        );
        let scenario: Scenario = serde_json::from_str(SCENARIO).unwrap();
        assert_eq!(scenario_id(&scenario.name), scenario.id);
        let note: AnalysisNote = serde_json::from_str(ANALYSIS).unwrap();
        assert_eq!(
            analysis_id(&note.incident_ref, &note.analyst.name, 1),
            note.id
        );
    }

    /// Expected values computed with `scripts/synthetic/udm_ids.py` (Python 3.13).
    #[test]
    fn stix_indicator_id_matches_python() {
        let cases = [
            (
                EntityType::Ip,
                "203.0.113.50",
                "indicator--ea041832-7ba2-5fe8-bba7-e21c33a5c993",
            ),
            (
                EntityType::Domain,
                " Evil.EXAMPLE ",
                "indicator--7cc81dff-4b4e-5ac4-bacc-40dcd88532f3",
            ),
            (
                EntityType::File,
                "  ABCDEF0123 ",
                "indicator--eaa81927-a8a4-5a51-b6d5-4a3a138c52f5",
            ),
            (
                EntityType::Url,
                "HTTPS://x.example/\u{130}",
                "indicator--518ca3a1-7c18-5f69-ae7a-23ef0a50b24f",
            ),
        ];
        for (observable_type, value, id) in cases {
            assert_eq!(
                stix_indicator_id(observable_type, value).as_str(),
                id,
                "{value:?}"
            );
        }
    }

    /// Expected values computed with `scripts/synthetic/udm_ids.py` (Python 3.13).
    #[test]
    fn matches_python_on_reference_names() {
        assert_eq!(
            log_id("logs-sysmon-2026.11.20", "syn-0001").as_str(),
            "log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f"
        );
        assert_eq!(
            scenario_id("ws-to-dc-credential-theft").as_str(),
            "scn--d22933fa-6cbc-514b-bd92-00dba7f532f2"
        );
        assert_eq!(
            entity_id(EntityType::Service, "dc01.corp.example|psexesvc").as_str(),
            "ent--68dae847-ed73-5046-8102-aa84e7c30971"
        );
    }

    /// Expected values computed with `scripts/synthetic/udm_ids.py` (Python 3).
    #[test]
    fn matches_python_on_unicode_and_native_ids() {
        assert_eq!(
            event_id_native("edr", "abc-1").as_str(),
            "evt--dde43b5d-a55d-54a6-b6f2-9cd03a683fec"
        );
        let cases = [
            (
                EntityType::Host,
                "\u{1c} HOST\u{130}.Example\u{2003}",
                "host\u{69}\u{307}.example",
                "ent--88c9359d-b175-54e4-b251-ae77a43a7a36",
            ),
            (
                EntityType::Host,
                "\u{39f}\u{394}\u{39f}\u{3a3}.example",
                "\u{3bf}\u{3b4}\u{3bf}\u{3c3}.example",
                "ent--5ee558b1-f5d6-5fe2-ac5e-8a1d0d1331d5",
            ),
            (
                EntityType::Host,
                "Stra\u{df}e.example",
                "stra\u{df}e.example",
                "ent--a870c1b0-3a55-5691-84a3-b1020f7c5bc5",
            ),
            (
                EntityType::Host,
                "\u{a0}x.example\u{1f}",
                "x.example",
                "ent--693bf9a1-0829-5819-9eef-62ee4da786a0",
            ),
            (
                EntityType::Ip,
                "\u{1c} 192.0.2.1 \u{1f}",
                "192.0.2.1",
                "ent--b171ad5e-eb18-5006-9597-eb10e11af39f",
            ),
        ];
        for (entity_type, key, normalised, id) in cases {
            assert_eq!(normalise_key(entity_type, key), normalised, "{key:?}");
            assert_eq!(entity_id(entity_type, key).as_str(), id, "{key:?}");
        }
    }

    #[test]
    fn process_keys_keep_case() {
        assert_eq!(
            normalise_key(EntityType::Process, " WS042|1|T "),
            "WS042|1|T"
        );
    }
}
