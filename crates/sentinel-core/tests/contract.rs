//! The shared fixture must parse identically on both sides of the wire.

use sentinel_core::{CONTRACT_VERSION, Severity, TriagedAlert};

const FIXTURE: &str = include_str!("../../../schemas/examples/triaged-alert.v1.json");

#[test]
fn shared_fixture_round_trips() {
    let alert: TriagedAlert = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(alert.contract_version, CONTRACT_VERSION);
    assert_eq!(alert.severity, Severity::Critical);
    assert!(alert.severity.is_forwarded());
    assert_eq!(alert.fingerprints[0].attack_technique, "T1003.001");

    let reserialised = serde_json::to_value(&alert).unwrap();
    let reparsed: TriagedAlert = serde_json::from_value(reserialised).unwrap();
    assert_eq!(alert, reparsed);
}
