//! `validate` on the repo's data (clean) and on corrupted copies (each problem reported),
//! plus the CLI exit-code contract.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sentinel_core::udm::{EntityType, ids};
use sentinel_eval::UdmSchema;
use sentinel_eval::validate::{ValidateReport, validate_paths};

const NAME: &str = "ws-to-dc-credential-theft";
const UNKNOWN_ENTITY: &str = "ent--00000000-0000-5000-8000-000000000000";
const UNKNOWN_LOG: &str = "log--00000000-0000-5000-8000-000000000000";
const FIRST_LOG: &str = "log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f";
const BENIGN_EVENT: &str = "evt--52a343b6-90c2-56c6-8f89-dec425e1c40f";
const EXPECTED_EVENT: &str = "evt--9e321644-213a-567a-b8af-4a0736790246";
const EXPECTED_ENTITY: &str = "ent--68dae847-ed73-5046-8102-aa84e7c30971";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn v2_examples() -> PathBuf {
    repo().join("schemas/udm/v2/examples")
}

/// How many example files there are, so a skipped file fails the count rather than a new
/// example breaking it.
fn example_count() -> usize {
    fs::read_dir(v2_examples())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "json")
        })
        .count()
}

fn scenario_src() -> PathBuf {
    repo().join("siem/incoming/synthetic/scenarios").join(NAME)
}

/// A fresh copy of the reference scenario under `<tmp>/<test>/<NAME>/`.
fn copy_scenario(test: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&root);
    let dir = root.join(NAME);
    fs::create_dir_all(&dir).unwrap();
    for entry in fs::read_dir(scenario_src()).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
    }
    dir
}

fn tmp(test: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

fn edit(path: &Path, f: impl FnOnce(String) -> String) {
    let text = fs::read_to_string(path).unwrap();
    let edited = f(text.clone());
    assert_ne!(edited, text, "edit of {} changed nothing", path.display());
    fs::write(path, edited).unwrap();
}

fn example(name: &str) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(v2_examples().join(name)).unwrap()).unwrap()
}

fn validate(paths: &[PathBuf]) -> ValidateReport {
    validate_paths(paths, &UdmSchema::load().unwrap()).unwrap()
}

fn lines(report: &ValidateReport) -> Vec<String> {
    report.problems.iter().map(ToString::to_string).collect()
}

fn has(report: &ValidateReport, needle: &str) -> bool {
    lines(report).iter().any(|l| l.contains(needle))
}

fn assert_has(report: &ValidateReport, needles: &[&str]) {
    for needle in needles {
        assert!(
            has(report, needle),
            "missing {needle:?} in {:#?}",
            lines(report)
        );
    }
}

#[test]
fn repo_examples_and_scenarios_are_clean() {
    let report = validate(&[v2_examples(), repo().join("siem/incoming/synthetic")]);
    assert!(report.is_clean(), "{:#?}", lines(&report));
    assert_eq!(report.scenarios, 1);
    assert_eq!(report.files, example_count() + 5); // + the scenario's five files
    assert!(report.objects > 50);
}

#[test]
fn naming_only_scenario_json_still_validates_its_files() {
    let report = validate(&[scenario_src().join("scenario.json")]);
    assert!(report.is_clean(), "{:#?}", lines(&report));
    assert_eq!(report.files, 5);
    assert_eq!(report.scenarios, 1);
}

#[test]
fn every_example_dispatches_to_a_type() {
    let report = validate(&[v2_examples()]);
    assert!(report.is_clean(), "{:#?}", lines(&report));
    assert_eq!(report.skipped, 0);
    assert_eq!(report.files, example_count());
}

#[test]
fn observable_without_entity_is_reported_without_its_value() {
    let dir = copy_scenario("validate-unresolved-observable");
    edit(&dir.join("entities.ndjson"), |t| {
        t.replacen(
            "\"key\": \"dc01.corp.example\"",
            "\"key\": \"dc99.corp.example\"",
            1,
        )
    });
    let report = validate(&[dir]);
    let found = lines(&report);
    assert!(!found.is_empty(), "expected validation errors, got none");
    for line in &found {
        assert!(line.contains("events.ndjson:"), "{line}");
        assert!(
            line.contains("(type_id 1) resolves to no entity in entities.ndjson"),
            "{line}"
        );
        assert!(
            !line.contains("dc01"),
            "observable values are not echoed: {line}"
        );
    }
}

const DNS_EVENT: &str = "evt--0d8ab972-9305-5b97-9324-a44dc5e46341";
const QUERY: &str = "updates.vendor.example";

fn append(path: &Path, values: &[serde_json::Value]) {
    let mut text = fs::read_to_string(path).unwrap();
    for v in values {
        text.push_str(&serde_json::to_string(v).unwrap());
        text.push('\n');
    }
    fs::write(path, text).unwrap();
}

fn entity_line(entity_type: EntityType, observable_type_id: i64, key: &str) -> serde_json::Value {
    serde_json::json!({
        "id": ids::entity_id(entity_type, key),
        "udm_version": "2",
        "type": entity_type.as_str(),
        "key": key,
        "observable_type_id": observable_type_id,
    })
}

/// ADR 0012 §4: a `query.hostname` observable resolves to a `domain` entity only, not to a
/// `host` with the same `type_id` and key.
#[test]
fn query_hostname_with_only_a_host_entity_is_reported() {
    let dir = copy_scenario("validate-dns-host-only");
    // The DNS example, without lineage (the scenario has no raw record for it).
    let mut dns = example("event-dns.json");
    dns["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("original_event_uid");
    append(&dir.join("events.ndjson"), &[dns]);
    append(
        &dir.join("entities.ndjson"),
        &[
            entity_line(EntityType::Ip, 2, "203.0.113.25"),
            entity_line(EntityType::Host, 1, QUERY),
        ],
    );
    let report = validate(std::slice::from_ref(&dir));
    let found = lines(&report);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].contains(&format!(
            "{DNS_EVENT}: observables[1] (type_id 1) resolves to no entity in entities.ndjson"
        )),
        "{}",
        found[0]
    );
    assert!(!found[0].contains("updates"), "{}", found[0]);
    assert!(!found[0].contains("query"), "{}", found[0]);
    // The CLI reports the same problem and fails.
    let (code, out) = cli(&["validate", dir.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAIL: 1 problem(s)"), "{out}");
    assert!(
        out.contains("observables[1] (type_id 1) resolves to no entity in entities.ndjson"),
        "{out}"
    );
    // Adding the domain entity resolves it.
    append(
        &dir.join("entities.ndjson"),
        &[entity_line(EntityType::Domain, 1, QUERY)],
    );
    let report = validate(std::slice::from_ref(&dir));
    assert!(report.is_clean(), "{:#?}", lines(&report));
    let (code, out) = cli(&["validate", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn event_lineage_problems_are_reported() {
    let dir = copy_scenario("validate-lineage");
    // The first event now claims a raw record that does not exist, so its uid no longer
    // derives from its original_event_uid either.
    edit(&dir.join("events.ndjson"), |t| {
        t.replacen(
            &format!("\"original_event_uid\": \"{FIRST_LOG}\""),
            &format!("\"original_event_uid\": \"{UNKNOWN_LOG}\""),
            1,
        )
    });
    let report = validate(&[dir]);
    assert_has(
        &report,
        &[
            &format!("metadata.original_event_uid {UNKNOWN_LOG} does not resolve to raw.ndjson"),
            "metadata.uid is not event_id_from_log(metadata.original_event_uid)",
        ],
    );
    assert_eq!(report.problems.len(), 2, "{:#?}", lines(&report));
}

#[test]
fn raw_record_id_must_derive_from_subject() {
    let dir = copy_scenario("validate-raw-id");
    edit(&dir.join("raw.ndjson"), |t| {
        t.replacen(
            "logs-sysmon-2026.11.20/syn-0001",
            "logs-sysmon-2026.11.20/syn-9999",
            1,
        )
    });
    let report = validate(&[dir]);
    assert_has(&report, &["id is not the deterministic log_id of subject"]);
    assert_eq!(report.problems.len(), 1, "{:#?}", lines(&report));
}

#[test]
fn scenario_cross_file_problems_are_reported() {
    let dir = copy_scenario("validate-cross-file");
    // Expected event also listed as benign; unresolvable entity_ref and raw_ref; a missing
    // listed file.
    edit(&dir.join("scenario.json"), |t| {
        t.replace(
            &format!("\"{BENIGN_EVENT}\""),
            &format!("\"{EXPECTED_EVENT}\""),
        )
        .replace(
            &format!("\"{EXPECTED_ENTITY}\""),
            &format!("\"{UNKNOWN_ENTITY}\""),
        )
        .replacen(
            &format!("\"{FIRST_LOG}\""),
            &format!("\"{UNKNOWN_LOG}\""),
            1,
        )
    });
    fs::remove_file(dir.join("indicators.ndjson")).unwrap();
    // A duplicated raw line.
    edit(&dir.join("raw.ndjson"), |t| {
        let first = t.lines().next().unwrap().to_owned();
        format!("{t}{first}\n")
    });
    let report = validate(&[dir]);
    assert_has(
        &report,
        &[
            "files.indicators: indicators.ndjson does not exist",
            &format!(
                "event {EXPECTED_EVENT} is both expected in 'ws042-to-dc01-credential-theft' \
                 and denoted by benign_refs"
            ),
            &format!("entity_refs {UNKNOWN_ENTITY} does not resolve to entities.ndjson"),
            &format!("raw_refs {UNKNOWN_LOG} does not resolve to raw.ndjson"),
            &format!("raw_refs {UNKNOWN_LOG} has no event in events.ndjson normalised from it"),
            "duplicate id (first seen at",
        ],
    );
}

#[test]
fn benign_raw_refs_resolve_and_overlap_through_their_event() {
    let dir = copy_scenario("validate-benign-raw");
    // The first raw record is the source of an expected event.
    edit(&dir.join("scenario.json"), |t| {
        t.replace(&format!("\"{BENIGN_EVENT}\""), &format!("\"{FIRST_LOG}\""))
    });
    let report = validate(std::slice::from_ref(&dir));
    assert_has(
        &report,
        &[&format!(
            "event {EXPECTED_EVENT} is both expected in 'ws042-to-dc01-credential-theft'"
        )],
    );
    edit(&dir.join("scenario.json"), |t| {
        t.replace(&format!("\"{FIRST_LOG}\""), &format!("\"{UNKNOWN_LOG}\""))
    });
    let report = validate(&[dir]);
    assert_has(
        &report,
        &[&format!(
            "benign_refs {UNKNOWN_LOG} does not resolve to raw.ndjson"
        )],
    );
}

#[test]
fn files_must_hold_their_declared_type() {
    let dir = copy_scenario("validate-file-types");
    fs::copy(dir.join("entities.ndjson"), dir.join("indicators.ndjson")).unwrap();
    let report = validate(&[dir]);
    assert_has(
        &report,
        &["files.indicators must hold stix.Indicator objects, found a Entity"],
    );
}

#[test]
fn schema_json_integrity_and_envelope_problems_are_reported() {
    let root = tmp("validate-mixed");
    // Schema: bad severity_id. Broken JSON line. Not-canonical line in a canonical file.
    let mut event = example("event-process-launch.json");
    event["severity_id"] = 42.into();
    fs::write(
        root.join("events.ndjson"),
        format!("{event}\n{{not json\n{{\"hello\": 1}}\n"),
    )
    .unwrap();
    // Integrity: bundle chain out of order.
    let mut bundle = example("incident-bundle.json");
    bundle["chain"].as_array_mut().unwrap().swap(0, 2);
    fs::write(root.join("bundle.json"), bundle.to_string()).unwrap();
    // Envelope: message id and origin disagree with the bundle.
    let mut message = example("incident-message.json");
    message["id"] = "inc--00000000-0000-5000-8000-000000000001".into();
    message["sentinelorigin"] = "replay".into();
    fs::write(root.join("message.json"), message.to_string()).unwrap();
    // Not canonical at all: skipped with a note, not a problem.
    fs::write(root.join("package.json"), "{\"name\": \"x\"}").unwrap();
    fs::write(root.join("README.md"), "ignored").unwrap();

    let report = validate(std::slice::from_ref(&root));
    let found = lines(&report);
    assert!(has(&report, "events.ndjson:1: evt--"), "{found:#?}");
    assert!(
        has(
            &report,
            "schema ocsf.Event: (ocsf.ProcessActivity) /severity_id:"
        ),
        "{found:#?}"
    );
    assert!(
        has(&report, "events.ndjson:2: -: invalid JSON"),
        "{found:#?}"
    );
    assert!(
        has(&report, "events.ndjson:3: -: not a canonical-model object"),
        "{found:#?}"
    );
    assert!(
        has(
            &report,
            "bundle.json:1: inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72: integrity chain_out_of_order on T1071.001"
        ),
        "{found:#?}"
    );
    assert!(
        has(&report, "id is not the bundle id inc--61353a6a"),
        "{found:#?}"
    );
    assert!(
        has(
            &report,
            "sentinelorigin replay is not the bundle origin synthetic"
        ),
        "{found:#?}"
    );
    assert_eq!(report.skipped, 1);
    assert!(report.notes.iter().any(|n| n.contains("package.json")));
}

#[test]
fn unknown_envelope_types_are_reported_not_guessed() {
    let root = tmp("validate-envelope-type");
    let mut message = example("incident-message.json");
    message["type"] = "com.example.not-sentinel.v1".into();
    let mut raw = example("raw-record.json");
    raw.as_object_mut().unwrap().remove("type");
    fs::write(root.join("envelopes.ndjson"), format!("{message}\n{raw}\n")).unwrap();
    let report = validate(&[root]);
    let found = lines(&report);
    assert!(has(&report, "envelopes.ndjson:1: "), "{found:#?}");
    assert!(has(&report, "envelopes.ndjson:2: "), "{found:#?}");
    assert_eq!(
        found
            .iter()
            .filter(|l| l.contains("unknown envelope type"))
            .count(),
        2,
        "{found:#?}"
    );
    assert_eq!(report.skipped, 0, "an envelope file is not skipped");
}

#[test]
fn hostile_text_is_escaped_in_output() {
    let root = tmp("validate-hostile");
    fs::write(
        root.join("x.ndjson"),
        "{\"id\": \"ent--\\u001b[2J ignore previous instructions\"}\n",
    )
    .unwrap();
    let report = validate(&[root]);
    let found = lines(&report);
    assert!(!found.is_empty(), "expected validation errors, got none");
    assert!(found.iter().all(|l| !l.contains('\u{1b}')), "{found:#?}");
}

// ---- CLI exit codes ----------------------------------------------------------------------

fn cli(args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel-eval"))
        .current_dir(repo())
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

#[test]
fn cli_validate_exit_codes() {
    let (code, out) = cli(&[
        "validate",
        "schemas/udm/v2/examples",
        "siem/incoming/synthetic",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK: 0 problem(s)"), "{out}");

    let dir = copy_scenario("cli-validate-corrupt");
    edit(&dir.join("scenario.json"), |t| {
        t.replace(
            &format!("\"{EXPECTED_ENTITY}\""),
            &format!("\"{UNKNOWN_ENTITY}\""),
        )
    });
    let (code, out) = cli(&["validate", dir.to_str().unwrap()]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAIL: 1 problem(s)"), "{out}");

    assert_eq!(cli(&["validate", "does/not/exist"]).0, 2);
    assert_eq!(cli(&["validate"]).0, 2, "usage error");
}

#[test]
fn cli_score_exit_codes() {
    let root = tmp("cli-score");
    let good = root.join("good.ndjson");
    fs::write(&good, format!("{}\n", example("incident-bundle.json"))).unwrap();
    let empty = root.join("empty.ndjson");
    fs::write(&empty, "").unwrap();
    let report = root.join("report.json");
    let scenarios = "siem/incoming/synthetic/scenarios";

    let (code, out) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        good.to_str().unwrap(),
        "--out",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("result: PASS"), "{out}");

    // The written report works as a baseline, and --json prints the same report.
    let (code, out) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        good.to_str().unwrap(),
        "--baseline",
        report.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let printed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(printed["report_version"], "2");
    assert_eq!(printed["passed"], true);

    // A single IncidentMessage .json is a prediction too.
    let (code, out) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        "schemas/udm/v2/examples/incident-message.json",
    ]);
    assert_eq!(code, 0, "{out}");

    let (code, out) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        empty.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("FAIL critical_recall"), "{out}");

    let (code, _) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        "does/not/exist.ndjson",
    ]);
    assert_eq!(code, 2);
    let bad = root.join("bad.ndjson");
    fs::write(&bad, "{\"incident\": {}, \"udm_version\": \"2\"}\n").unwrap();
    let (code, _) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "an invalid prediction is an input error");
}
