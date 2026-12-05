//! Scoring with hand-built predictions against the reference scenario (plan 0002, step 5).
//! There is no detector: every prediction here is the example bundle or a mutation of it.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};

use sentinel_core::udm::{
    BenignRef, Entity, IncidentBundle, IncidentId, LogId, NonEmpty, OcsfEvent, SentinelSeverityId,
    SeverityId, ViolationCode, ids,
};
use sentinel_eval::score::{
    Baseline, GATE_BENIGN_LEAKAGE, GATE_COMPLETENESS, GATE_CRITICAL_RECALL, GATE_HIGH_PRECISION,
    GATE_INTEGRITY, LoadedScenario, REPORT_VERSION, Report, load_predictions, load_scenarios,
    score,
};
use sentinel_eval::{UdmSchema, render};

const LABEL: &str = "ws-to-dc-credential-theft/ws042-to-dc01-credential-theft";
const SCENARIO_DIR: &str = "siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft";
const ADMIN_SHARE_EVENT: &str = "evt--10e0b84e-f78d-5683-941f-a2c55707b3be";
const BENIGN_EVENT: &str = "evt--52a343b6-90c2-56c6-8f89-dec425e1c40f";
const OTHER_ID: &str = "inc--00000000-0000-5000-8000-000000000001";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scenarios() -> Vec<LoadedScenario> {
    load_scenarios(&repo().join("siem/incoming/synthetic/scenarios")).unwrap()
}

fn example() -> IncidentBundle {
    let text =
        fs::read_to_string(repo().join("schemas/udm/v2/examples/incident-bundle.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn ndjson<T: serde::de::DeserializeOwned>(file: &str) -> Vec<T> {
    fs::read_to_string(repo().join(SCENARIO_DIR).join(file))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn run(predictions: &[IncidentBundle], baseline: Option<&Baseline>) -> Report {
    score(&scenarios(), predictions, baseline)
}

fn passed(report: &Report, gate: &str) -> bool {
    report.gate(gate).unwrap().passed
}

fn failures(report: &Report, gate: &str) -> String {
    report.gate(gate).unwrap().failures.join("\n")
}

/// Every gate except `failing` passes, and `failing` fails.
fn only_gate_fails(report: &Report, failing: &str) {
    for gate in &report.gates {
        assert_eq!(
            gate.passed,
            gate.name != failing,
            "gate {}: {:?}",
            gate.name,
            gate.failures
        );
    }
    assert!(!report.passed);
}

/// Set the incident's severity, lowering any finding above it so the bundle stays consistent
/// (`severity_below_member`) and only the gate under test is at stake.
fn set_severity(bundle: &mut IncidentBundle, severity: SentinelSeverityId) {
    bundle.incident.base.severity_id = severity;
    bundle.incident.base.severity = Some(severity.caption().to_owned());
    for finding in &mut bundle.findings {
        if finding.base.severity_id.rank() > severity.rank() {
            finding.base.severity_id = severity;
            finding.base.severity = Some(severity.caption().to_owned());
        }
    }
}

/// The example under another incident ID, without analysis notes (they cite the original).
fn renamed(id: &str) -> IncidentBundle {
    let mut bundle = example();
    let id: IncidentId = id.parse().unwrap();
    bundle.id = id.clone();
    bundle.incident.base.metadata.uid = id;
    bundle.analysis = None;
    bundle
}

#[test]
fn perfect_prediction_passes_every_gate() {
    let report = run(&[example()], None);
    assert!(report.passed, "{}", render::table(&report));
    let m = &report.metrics;
    assert_eq!(m.recall.critical.value, Some(1.0));
    assert_eq!(m.recall.high.value, None, "nothing expected at high");
    assert_eq!(m.precision.critical.value, Some(1.0));
    assert_eq!(m.overall.f1, Some(1.0));
    assert!(m.techniques.values().all(|t| t.recalled == t.expected));
    assert_eq!(m.techniques.len(), 6);
    let expected = &report.expected[0];
    assert!(expected.detected);
    assert_eq!(expected.min_severity_id, SeverityId::Critical);
    let c = expected.completeness.as_ref().unwrap();
    assert_eq!((c.events.covered, c.events.expected), (7, 7));
    assert_eq!((c.entities.covered, c.entities.expected), (12, 12));
    assert_eq!((c.techniques.covered, c.techniques.expected), (6, 6));
    assert_eq!(c.order_ok, Some(true));
    assert!(c.complete);
    assert!(
        report.benign_leakage.is_empty(),
        "{:?}",
        report.benign_leakage
    );
    assert!(
        report.integrity_violations.is_empty(),
        "{:?}",
        report.integrity_violations
    );
}

#[test]
fn predictions_file_round_trip_scores_the_same() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("score-predictions-file");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("incidents.ndjson");
    fs::write(
        &path,
        format!("{}\n", serde_json::to_string(&example()).unwrap()),
    )
    .unwrap();
    let predictions = load_predictions(&path, &UdmSchema::load().unwrap()).unwrap();
    assert_eq!(predictions, [example()]);
    assert!(run(&predictions, None).passed);
}

#[test]
fn incident_messages_are_scored_as_their_bundles() {
    let message = repo().join("schemas/udm/v2/examples/incident-message.json");
    let predictions = load_predictions(&message, &UdmSchema::load().unwrap()).unwrap();
    assert_eq!(predictions.len(), 1);
    assert_eq!(predictions[0].id, example().id);
    assert!(run(&predictions, None).passed);

    // A message whose id is not its bundle's is an input error.
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&message).unwrap()).unwrap();
    value["id"] = OTHER_ID.into();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("score-message-id");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("messages.ndjson");
    fs::write(&path, format!("{value}\n")).unwrap();
    let err = load_predictions(&path, &UdmSchema::load().unwrap()).unwrap_err();
    assert!(err.to_string().contains("is not its bundle id"), "{err}");
}

#[test]
fn other_object_kinds_are_not_predictions() {
    let entity = repo().join("schemas/udm/v2/examples/entity.json");
    let err = load_predictions(&entity, &UdmSchema::load().unwrap()).unwrap_err();
    assert!(
        err.to_string()
            .contains("neither an IncidentBundle nor an IncidentMessage"),
        "{err}"
    );
}

#[test]
fn predictions_with_an_unknown_envelope_type_are_rejected() {
    let text =
        fs::read_to_string(repo().join("schemas/udm/v2/examples/incident-message.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["type"] = "com.example.incident.v2".into();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("score-envelope-type");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("messages.ndjson");
    fs::write(&path, format!("{value}\n")).unwrap();
    let err = load_predictions(&path, &UdmSchema::load().unwrap()).unwrap_err();
    assert!(err.to_string().contains("unknown envelope type"), "{err}");
}

/// (a) One member event dropped (with its finding ref): the incident is incomplete.
#[test]
fn missing_member_event_fails_completeness() {
    let mut bundle = example();
    let events: Vec<OcsfEvent> = bundle
        .events
        .iter()
        .filter(|e| e.uid().as_str() != ADMIN_SHARE_EVENT)
        .cloned()
        .collect();
    bundle.events = events.try_into().unwrap();
    for finding in &mut bundle.findings {
        let related: Vec<_> = finding
            .finding_info
            .related_events
            .iter()
            .filter(|r| r.uid.as_str() != ADMIN_SHARE_EVENT)
            .cloned()
            .collect();
        // Every finding has another member event.
        finding.finding_info.related_events = related.try_into().unwrap();
    }
    let report = run(&[bundle], None);
    only_gate_fails(&report, GATE_COMPLETENESS);
    let c = report.expected[0].completeness.as_ref().unwrap();
    assert_eq!((c.events.covered, c.events.expected), (6, 7));
    assert_eq!(c.events.missing, [ADMIN_SHARE_EVENT]);
    let why = failures(&report, GATE_COMPLETENESS);
    assert!(
        why.contains(LABEL) && why.contains(ADMIN_SHARE_EVENT),
        "{why}"
    );
    assert!(
        report.expected[0].detected,
        "still detected, just incomplete"
    );
}

/// (b) Right events, wrong severity: a critical incident forwarded as high is a miss.
#[test]
fn high_instead_of_critical_fails_critical_recall() {
    let mut bundle = example();
    set_severity(&mut bundle, SentinelSeverityId::High);
    let report = run(&[bundle], None);
    only_gate_fails(&report, GATE_CRITICAL_RECALL);
    assert_eq!(report.metrics.recall.critical.value, Some(0.0));
    assert!(!report.expected[0].detected);
    assert!(report.expected[0].completeness.is_none());
    // It is still the match, so it is a high true positive, and techniques are not recalled.
    assert_eq!(report.metrics.precision.high.value, Some(1.0));
    assert!(report.metrics.techniques.values().all(|t| t.recalled == 0));
    let why = failures(&report, GATE_CRITICAL_RECALL);
    assert!(
        why.contains(LABEL) && why.contains("is severity_id 4 (High), needs 5 (Critical)"),
        "{why}"
    );
}

/// Add `event` to `bundle`, with the entities its observables resolve to, inside the bounds,
/// so the bundle stays closed under reference. An observable resolves to the entity with its
/// derived entity type, `type_id` and `value` (ADR 0012 §4), as in `check_integrity`.
fn add_member(bundle: &mut IncidentBundle, event: OcsfEvent) {
    let entities: Vec<Entity> = ndjson("entities.ndjson");
    for o in &event.base().observables {
        let key = o
            .resolution_key()
            .expect("every scenario observable derives an entity type");
        let carried = bundle.entities.iter().any(|e| e.resolution_key() == key);
        if !carried {
            let entity = entities.iter().find(|e| e.resolution_key() == key).unwrap();
            bundle.entities.push(entity.clone());
        }
    }
    let time = event.base().time;
    bundle.incident.start_time = bundle.incident.start_time.min(time);
    bundle.incident.end_time = bundle.incident.end_time.max(time);
    bundle.events.push(event).unwrap();
}

fn benign_event() -> OcsfEvent {
    let events: Vec<OcsfEvent> = ndjson("events.ndjson");
    events
        .into_iter()
        .find(|e| e.uid().as_str() == BENIGN_EVENT)
        .unwrap()
}

/// (c) A benign look-alike carried inside the forwarded incident is leakage.
#[test]
fn benign_event_inside_forwarded_incident_leaks() {
    let mut bundle = example();
    add_member(&mut bundle, benign_event());
    let report = run(&[bundle], None);
    only_gate_fails(&report, GATE_BENIGN_LEAKAGE);
    assert_eq!(report.benign_leakage.len(), 1);
    assert_eq!(report.benign_leakage[0].event, BENIGN_EVENT);
    assert_eq!(report.benign_leakage[0].reference, BENIGN_EVENT);
    let why = failures(&report, GATE_BENIGN_LEAKAGE);
    assert!(
        why.contains("ws-to-dc-credential-theft") && why.contains(BENIGN_EVENT),
        "{why}"
    );
}

/// A raw benign reference denotes the event normalised from it, by deterministic ID.
#[test]
fn raw_benign_refs_leak_through_their_event() {
    let event = benign_event();
    let raw: LogId = event.base().metadata.original_event_uid.clone().unwrap();
    assert_eq!(ids::event_id_from_log(&raw), *event.uid(), "precondition");
    let mut scenarios = scenarios();
    scenarios[0].scenario.benign_refs = vec![BenignRef::Raw(raw.clone())];
    let mut bundle = example();
    add_member(&mut bundle, event);
    let report = score(&scenarios, &[bundle], None);
    assert!(!passed(&report, GATE_BENIGN_LEAKAGE));
    assert_eq!(report.benign_leakage[0].reference, raw.as_str());
    assert_eq!(report.benign_leakage[0].event, BENIGN_EVENT);
    assert!(failures(&report, GATE_BENIGN_LEAKAGE).contains(&format!("(from {raw})")));
}

/// `raw_refs` alone resolve to the same events as `event_refs`.
#[test]
fn raw_refs_resolve_through_event_id_from_log() {
    let mut scenarios = scenarios();
    let expected = &mut scenarios[0].scenario.expected_incidents[0];
    assert!(expected.raw_refs.is_some(), "precondition");
    expected.event_refs = None;
    let report = score(&scenarios, &[example()], None);
    assert!(report.passed, "{}", render::table(&report));
    let c = report.expected[0].completeness.as_ref().unwrap();
    assert_eq!((c.events.covered, c.events.expected), (7, 7));
}

/// (d) A chain out of order breaks the expected order and the integrity invariant.
#[test]
fn swapped_chain_fails_order_and_integrity() {
    let mut bundle = example();
    bundle.chain.swap(0, 2);
    let report = run(&[bundle], None);
    assert!(!passed(&report, GATE_COMPLETENESS));
    assert!(!passed(&report, GATE_INTEGRITY));
    assert!(passed(&report, GATE_CRITICAL_RECALL));
    assert!(passed(&report, GATE_BENIGN_LEAKAGE));
    let c = report.expected[0].completeness.as_ref().unwrap();
    assert_eq!(c.order_ok, Some(false));
    assert!(
        !report.integrity_violations.is_empty(),
        "{:?}",
        report.integrity_violations
    );
    assert!(
        report
            .integrity_violations
            .iter()
            .all(|v| v.violation.code == ViolationCode::ChainOutOfOrder)
    );
    assert!(failures(&report, GATE_COMPLETENESS).contains("chain order"));
}

/// An integrity violation alone fails only the integrity gate.
#[test]
fn integrity_violation_fails_the_integrity_gate() {
    let mut bundle = example();
    bundle.triage_reasons = NonEmpty::one("  ".try_into().unwrap());
    let report = run(&[bundle], None);
    only_gate_fails(&report, GATE_INTEGRITY);
    assert!(
        failures(&report, GATE_INTEGRITY).contains("integrity empty_triage_reasons on inc--"),
        "{}",
        failures(&report, GATE_INTEGRITY)
    );
}

/// (e) No predictions: nothing detected, the critical gate fails.
#[test]
fn no_predictions_means_zero_recall() {
    let report = run(&[], None);
    only_gate_fails(&report, GATE_CRITICAL_RECALL);
    assert_eq!(report.metrics.recall.critical.value, Some(0.0));
    assert_eq!(report.metrics.overall.recall, Some(0.0));
    assert_eq!(report.metrics.precision.critical.value, None);
    assert!(failures(&report, GATE_CRITICAL_RECALL).contains(LABEL));
}

/// (f) High precision below the baseline is a regression.
#[test]
fn high_precision_regression_against_baseline() {
    // A second forwarded incident at high that matches nothing better than the critical one.
    let mut duplicate = renamed(OTHER_ID);
    set_severity(&mut duplicate, SentinelSeverityId::High);
    let predictions = [example(), duplicate];

    let baseline = Baseline {
        high_precision: Some(0.5),
    };
    let report = run(&predictions, Some(&baseline));
    only_gate_fails(&report, GATE_HIGH_PRECISION);
    assert_eq!(report.metrics.precision.high.value, Some(0.0));
    let why = failures(&report, GATE_HIGH_PRECISION);
    assert!(why.contains(OTHER_ID), "{why}");

    // Equal to the baseline is not a regression.
    let same = Baseline {
        high_precision: Some(0.0),
    };
    assert!(run(&predictions, Some(&same)).passed);
}

#[test]
fn tie_break_prefers_higher_severity_then_smaller_id() {
    let mut twin = renamed(OTHER_ID);
    // Same overlap, same severity: the lexicographically smaller ID wins.
    let report = run(&[example(), twin.clone()], None);
    assert_eq!(
        report.expected[0].matched.as_ref().unwrap().prediction,
        OTHER_ID
    );
    // Higher severity beats a smaller ID.
    set_severity(&mut twin, SentinelSeverityId::High);
    let report = run(&[example(), twin], None);
    assert_eq!(
        report.expected[0].matched.as_ref().unwrap().prediction,
        example().id.as_str()
    );
}

#[test]
fn unforwarded_predictions_are_ignored() {
    for severity in SentinelSeverityId::ALL
        .into_iter()
        .filter(|s| !s.is_forwarded())
    {
        let mut bundle = example();
        set_severity(&mut bundle, severity);
        let report = run(&[bundle], None);
        assert_eq!(report.inputs.forwarded_predictions, 0, "{severity}");
        assert!(report.expected[0].matched.is_none(), "{severity}");
        assert!(
            report.integrity_violations.is_empty(),
            "only forwarded ones are wire-checked"
        );
        assert!(!report.predictions[0].forwarded);
    }
}

#[test]
fn json_report_is_its_own_baseline() {
    let report = run(&[example()], None);
    let json = serde_json::to_string(&report).unwrap();
    let back: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["report_version"], REPORT_VERSION);
    assert_eq!(value["expected"][0]["min_severity_id"], 5);
    assert_eq!(value["predictions"][0]["severity_id"], 5);
    let baseline = Baseline::from_json(&json).unwrap();
    assert_eq!(baseline.high_precision, None);
    assert!(run(&[example()], Some(&baseline)).passed);
}

#[test]
fn scoring_is_deterministic() {
    let a = serde_json::to_string(&run(&[example()], None)).unwrap();
    let b = serde_json::to_string(&run(&[example()], None)).unwrap();
    assert_eq!(a, b);
}
