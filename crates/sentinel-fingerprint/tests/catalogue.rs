//! The Rust enum equals the catalogue (`schemas/threats/known-threats.v1.json`), entry by entry, and
//! the catalogue's `rust_normaliser` flag says the truth about the Rust normaliser.

#![cfg(test)]

use std::fs;
use std::path::Path;

use serde_json::Value;

use sentinel_fingerprint::{KnownThreat, SeverityFloor};
use sentinel_normalise::Registry;

fn catalogue() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/threats/known-threats.v1.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn strs(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

#[test]
fn the_enum_equals_the_catalogue_in_order() {
    let catalogue = catalogue();
    assert_eq!(catalogue["version"], 1);
    assert_eq!(catalogue["attack_version"], "20.1");
    assert_eq!(catalogue["ocsf_version"], "1.10.0");
    let floors = [
        SeverityFloor::Informational,
        SeverityFloor::Low,
        SeverityFloor::Medium,
        SeverityFloor::High,
        SeverityFloor::Critical,
    ];
    assert_eq!(
        strs(&catalogue["severity_floors"]),
        floors.map(SeverityFloor::as_str)
    );

    let entries = catalogue["threats"].as_array().unwrap();
    assert_eq!(entries.len(), KnownThreat::ALL.len());
    for (threat, entry) in KnownThreat::ALL.into_iter().zip(entries) {
        let info = threat.info();
        let at = entry["id"].as_str().unwrap();
        assert_eq!(info.id, at);
        assert_eq!(format!("{threat:?}"), entry["variant"], "{at}");
        assert_eq!(info.title, entry["title"], "{at}");
        assert_eq!(
            info.severity_floor.as_str(),
            entry["severity_floor"],
            "{at}"
        );
        assert_eq!(
            u64::from(info.class_uid),
            entry["ocsf"]["class_uid"],
            "{at}"
        );
        let activities: Vec<u64> = entry["ocsf"]["activity_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect();
        let ours: Vec<u64> = info.activity_ids.iter().copied().map(u64::from).collect();
        assert_eq!(ours, activities, "{at}");
        let attack: Vec<(&str, &str)> = entry["attack"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["technique"].as_str().unwrap(),
                    a["tactic"].as_str().unwrap(),
                )
            })
            .collect();
        let ours: Vec<_> = info
            .attack
            .iter()
            .map(|a| (a.technique, a.tactic))
            .collect();
        assert_eq!(ours, attack, "{at}");
        let sources: Vec<(&str, &str)> = entry["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["source_type"].as_str().unwrap(),
                    s["event_code"].as_str().unwrap(),
                )
            })
            .collect();
        let ours: Vec<_> = info
            .sources
            .iter()
            .map(|s| (s.source_type, s.event_code))
            .collect();
        assert_eq!(ours, sources, "{at}");
        assert_eq!(info.rust_normaliser, entry["rust_normaliser"], "{at}");
        assert_eq!(info.stub, entry["stub"], "{at}");
        assert_eq!(KnownThreat::from_id(at), Some(threat));
    }
}

#[test]
fn the_rust_normaliser_flag_matches_the_registry() {
    // `Registry::supports` is keyed by a numeric Windows event id. A source whose code is a word
    // (`GET`, `New-InboxRule`, `COPY`, `create`) therefore reads as unsupported. When a normaliser
    // for such a source lands, this test fails on purpose: extend it to that source's key then.
    let registry = Registry::with_defaults();
    for threat in KnownThreat::ALL {
        let info = threat.info();
        let supported = info.sources.iter().all(|s| {
            s.event_code
                .parse::<u32>()
                .is_ok_and(|code| registry.supports(s.source_type, code))
        });
        assert_eq!(supported, info.rust_normaliser, "{}", info.id);
    }
}

#[test]
fn severity_floors_map_to_ocsf_severity_ids() {
    // OCSF severity_id: 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical.
    let ids: Vec<u8> = [
        SeverityFloor::Informational,
        SeverityFloor::Low,
        SeverityFloor::Medium,
        SeverityFloor::High,
        SeverityFloor::Critical,
    ]
    .map(SeverityFloor::ocsf_severity_id)
    .to_vec();
    assert_eq!(ids, [1, 2, 3, 4, 5]);
}
