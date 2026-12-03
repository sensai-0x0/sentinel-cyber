//! Scoring with hand-built predictions against the reference scenario (plan 0001, item 3).
//! There is no detector: every prediction here is the example incident or a mutation of it.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};

use sentinel_core::Severity;
use sentinel_core::udm::{Entity, Event, Incident, ViolationCode};
use sentinel_eval::score::{
    Baseline, GATE_BENIGN_LEAKAGE, GATE_COMPLETENESS, GATE_CRITICAL_RECALL, GATE_HIGH_PRECISION,
    GATE_INTEGRITY, LoadedScenario, Report, load_predictions, load_scenarios, score,
};
use sentinel_eval::{UdmSchema, render};

const LABEL: &str = "ws-to-dc-credential-theft/ws042-to-dc01-credential-theft";
const SCENARIO_DIR: &str = "siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft";
const ADMIN_SHARE_EVENT: &str = "evt--10e0b84e-f78d-5683-941f-a2c55707b3be";
const BENIGN_EVENT: &str = "evt--52a343b6-90c2-56c6-8f89-dec425e1c40f";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scenarios() -> Vec<LoadedScenario> {
    load_scenarios(&repo().join("siem/incoming/synthetic/scenarios")).unwrap()
}

fn example() -> Incident {
    let text = fs::read_to_string(repo().join("schemas/udm/v1/examples/incident.json")).unwrap();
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

fn run(predictions: &[Incident], baseline: Option<&Baseline>) -> Report {
    score(&scenarios(), predictions, baseline).unwrap()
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
    let c = expected.completeness.as_ref().unwrap();
    assert_eq!((c.events.covered, c.events.expected), (7, 7));
    assert_eq!((c.entities.covered, c.entities.expected), (10, 10));
    assert_eq!((c.techniques.covered, c.techniques.expected), (6, 6));
    assert_eq!(c.order_ok, Some(true));
    assert!(c.complete);
    assert!(report.benign_leakage.is_empty());
    assert!(report.integrity_violations.is_empty());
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

/// (a) One member event dropped (with its finding ref): the incident is incomplete.
#[test]
fn missing_member_event_fails_completeness() {
    let mut incident = example();
    incident
        .events
        .retain(|e| e.id.as_str() != ADMIN_SHARE_EVENT);
    for finding in &mut incident.findings {
        finding
            .event_refs
            .retain(|e| e.as_str() != ADMIN_SHARE_EVENT);
    }
    let report = run(&[incident], None);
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
    let mut incident = example();
    incident.severity = Severity::High;
    let report = run(&[incident], None);
    only_gate_fails(&report, GATE_CRITICAL_RECALL);
    assert_eq!(report.metrics.recall.critical.value, Some(0.0));
    assert!(!report.expected[0].detected);
    assert!(report.expected[0].completeness.is_none());
    // It is still the match, so it is a high true positive, and techniques are not recalled.
    assert_eq!(report.metrics.precision.high.value, Some(1.0));
    assert!(report.metrics.techniques.values().all(|t| t.recalled == 0));
    let why = failures(&report, GATE_CRITICAL_RECALL);
    assert!(
        why.contains(LABEL) && why.contains("needs critical"),
        "{why}"
    );
}

/// (c) A benign look-alike carried inside the forwarded incident is leakage.
#[test]
fn benign_event_inside_forwarded_incident_leaks() {
    let mut incident = example();
    let events: Vec<Event> = ndjson("events.ndjson");
    let entities: Vec<Entity> = ndjson("entities.ndjson");
    let benign = events
        .into_iter()
        .find(|e| e.id.as_str() == BENIGN_EVENT)
        .unwrap();
    for link in &benign.entities {
        if !incident.entities.iter().any(|e| e.id == link.entity) {
            let entity = entities.iter().find(|e| e.id == link.entity).unwrap();
            incident.entities.push(entity.clone());
        }
    }
    // Keep the incident closed under reference so only the leakage gate is at stake.
    if benign.timestamp < incident.first_seen {
        incident.first_seen = benign.timestamp.clone();
    }
    if benign.timestamp > incident.last_seen {
        incident.last_seen = benign.timestamp.clone();
    }
    incident.events.push(benign);
    let report = run(&[incident], None);
    only_gate_fails(&report, GATE_BENIGN_LEAKAGE);
    assert_eq!(report.benign_leakage.len(), 1);
    assert_eq!(report.benign_leakage[0].event, BENIGN_EVENT);
    let why = failures(&report, GATE_BENIGN_LEAKAGE);
    assert!(
        why.contains("ws-to-dc-credential-theft") && why.contains(BENIGN_EVENT),
        "{why}"
    );
}

/// (d) A chain out of order breaks the expected order and the integrity invariant.
#[test]
fn swapped_chain_fails_order_and_integrity() {
    let mut incident = example();
    incident.techniques.swap(0, 2);
    let report = run(&[incident], None);
    assert!(!passed(&report, GATE_COMPLETENESS));
    assert!(!passed(&report, GATE_INTEGRITY));
    assert!(passed(&report, GATE_CRITICAL_RECALL));
    assert!(passed(&report, GATE_BENIGN_LEAKAGE));
    let c = report.expected[0].completeness.as_ref().unwrap();
    assert_eq!(c.order_ok, Some(false));
    assert!(
        report
            .integrity_violations
            .iter()
            .all(|v| v.violation.code == ViolationCode::ChainOutOfOrder)
    );
    assert!(failures(&report, GATE_COMPLETENESS).contains("chain order"));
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
    let mut duplicate = example();
    duplicate.id = "inc--00000000-0000-5000-8000-000000000001".parse().unwrap();
    duplicate.severity = Severity::High;
    duplicate.analysis = None; // its notes cite the original incident
    let predictions = [example(), duplicate];

    let baseline = Baseline {
        high_precision: Some(0.5),
    };
    let report = run(&predictions, Some(&baseline));
    only_gate_fails(&report, GATE_HIGH_PRECISION);
    assert_eq!(report.metrics.precision.high.value, Some(0.0));
    let why = failures(&report, GATE_HIGH_PRECISION);
    assert!(
        why.contains("inc--00000000-0000-5000-8000-000000000001"),
        "{why}"
    );

    // Equal to the baseline is not a regression.
    let same = Baseline {
        high_precision: Some(0.0),
    };
    assert!(run(&predictions, Some(&same)).passed);
}

#[test]
fn tie_break_prefers_higher_severity_then_smaller_id() {
    let mut twin = example();
    twin.id = "inc--00000000-0000-5000-8000-000000000001".parse().unwrap();
    twin.analysis = None;
    // Same overlap, same severity: the lexicographically smaller ID wins.
    let report = run(&[example(), twin.clone()], None);
    assert_eq!(
        report.expected[0].matched.as_ref().unwrap().prediction,
        twin.id.as_str()
    );
    // Higher severity beats a smaller ID.
    twin.severity = Severity::High;
    let report = run(&[example(), twin], None);
    assert_eq!(
        report.expected[0].matched.as_ref().unwrap().prediction,
        example().id.as_str()
    );
}

#[test]
fn unforwarded_predictions_are_ignored() {
    let mut incident = example();
    incident.severity = Severity::Medium;
    let report = run(&[incident], None);
    assert_eq!(report.inputs.forwarded_predictions, 0);
    assert!(report.expected[0].matched.is_none());
    assert!(
        report.integrity_violations.is_empty(),
        "only forwarded ones are wire-checked"
    );
}

#[test]
fn json_report_is_its_own_baseline() {
    let report = run(&[example()], None);
    let json = serde_json::to_string(&report).unwrap();
    let back: Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["report_version"], "1");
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
