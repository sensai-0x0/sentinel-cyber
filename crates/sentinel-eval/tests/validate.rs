//! `validate` on the repo's data (clean) and on corrupted copies (each problem reported),
//! plus the CLI exit-code contract.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sentinel_eval::UdmSchema;
use sentinel_eval::validate::{ValidateReport, validate_paths};

const NAME: &str = "ws-to-dc-credential-theft";
const UNKNOWN_ENTITY: &str = "ent--00000000-0000-5000-8000-000000000000";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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

fn edit(path: &Path, f: impl FnOnce(String) -> String) {
    let text = fs::read_to_string(path).unwrap();
    fs::write(path, f(text)).unwrap();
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

#[test]
fn repo_examples_and_scenarios_are_clean() {
    let report = validate(&[
        repo().join("schemas/udm/v1/examples"),
        repo().join("siem/incoming/synthetic"),
    ]);
    assert!(report.is_clean(), "{:#?}", lines(&report));
    assert_eq!(report.scenarios, 1);
    assert_eq!(report.files, 13);
    assert!(report.objects > 40);
}

#[test]
fn naming_only_scenario_json_still_validates_its_files() {
    let report = validate(&[scenario_src().join("scenario.json")]);
    assert!(report.is_clean(), "{:#?}", lines(&report));
    assert_eq!(report.files, 5);
    assert_eq!(report.scenarios, 1);
}

#[test]
fn event_linking_unknown_entity_is_reported() {
    let dir = copy_scenario("validate-unknown-entity");
    let events = dir.join("events.ndjson");
    edit(&events, |t| {
        t.replacen(
            "ent--49a6a66e-c028-567a-a6a9-062d5713fd18",
            UNKNOWN_ENTITY,
            1,
        )
    });
    let report = validate(&[dir]);
    let found = lines(&report);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with(&format!("{}:1: evt--", events.display())),
        "{}",
        found[0]
    );
    assert!(found[0].contains(&format!(
        "entity {UNKNOWN_ENTITY} does not resolve to entities.ndjson"
    )));
}

#[test]
fn scenario_cross_file_problems_are_reported() {
    let dir = copy_scenario("validate-cross-file");
    // Expected event also listed as benign; an unresolvable entity_ref; a missing listed file.
    edit(&dir.join("scenario.json"), |t| {
        t.replace(
            "\"evt--52a343b6-90c2-56c6-8f89-dec425e1c40f\"",
            "\"evt--9e321644-213a-567a-b8af-4a0736790246\"",
        )
        .replace(
            "\"ent--68dae847-ed73-5046-8102-aa84e7c30971\"",
            &format!("\"{UNKNOWN_ENTITY}\""),
        )
    });
    fs::remove_file(dir.join("indicators.ndjson")).unwrap();
    // A duplicated log line and an event whose source_log does not resolve.
    edit(&dir.join("logs.ndjson"), |t| {
        let first = t.lines().next().unwrap().to_owned();
        format!("{t}{first}\n")
    });
    edit(&dir.join("events.ndjson"), |t| {
        t.replacen(
            "log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f",
            "log--00000000-0000-5000-8000-000000000000",
            1,
        )
    });
    let report = validate(&[dir]);
    for needle in [
        "files.indicators: indicators.ndjson does not exist",
        "is both expected in 'ws042-to-dc01-credential-theft' and listed in benign_event_refs",
        &format!("entity_refs {UNKNOWN_ENTITY} does not resolve to entities.ndjson"),
        "duplicate id (first seen at",
        "source_log log--00000000-0000-5000-8000-000000000000 does not resolve to logs.ndjson",
    ] {
        assert!(
            has(&report, needle),
            "missing {needle:?} in {:#?}",
            lines(&report)
        );
    }
}

#[test]
fn schema_json_and_integrity_problems_are_reported() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("validate-mixed");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    // Schema: bad category. Broken JSON line. Not-UDM line in a UDM file.
    let event = fs::read_to_string(repo().join("schemas/udm/v1/examples/event.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&event).unwrap();
    value["category"] = "telepathy".into();
    fs::write(
        root.join("events.ndjson"),
        format!("{value}\n{{not json\n{{\"hello\": 1}}\n"),
    )
    .unwrap();
    // Integrity: incident chain out of order.
    let incident =
        fs::read_to_string(repo().join("schemas/udm/v1/examples/incident.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&incident).unwrap();
    value["techniques"].as_array_mut().unwrap().swap(0, 2);
    fs::write(root.join("incident.json"), value.to_string()).unwrap();
    // Not UDM at all: skipped with a note, not a problem.
    fs::write(root.join("package.json"), "{\"name\": \"x\"}").unwrap();
    fs::write(root.join("README.md"), "ignored").unwrap();

    let report = validate(std::slice::from_ref(&root));
    let found = lines(&report);
    assert!(has(&report, "events.ndjson:1: evt--"), "{found:#?}");
    assert!(has(&report, "schema Event: /category:"), "{found:#?}");
    assert!(
        has(&report, "events.ndjson:2: -: invalid JSON"),
        "{found:#?}"
    );
    assert!(
        has(&report, "events.ndjson:3: -: not a UDM object"),
        "{found:#?}"
    );
    assert!(
        has(&report, "integrity chain_out_of_order on T1071.001"),
        "{found:#?}"
    );
    assert_eq!(report.skipped, 1);
    assert!(report.notes.iter().any(|n| n.contains("package.json")));
}

#[test]
fn hostile_text_is_escaped_in_output() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("validate-hostile");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("x.ndjson"),
        "{\"id\": \"evt--\\u001b[2J ignore previous instructions\"}\n",
    )
    .unwrap();
    let report = validate(&[root]);
    let found = lines(&report);
    assert!(!found.is_empty());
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
        "schemas/udm/v1/examples",
        "siem/incoming/synthetic",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("OK: 0 problem(s)"), "{out}");

    let dir = copy_scenario("cli-validate-corrupt");
    edit(&dir.join("events.ndjson"), |t| {
        t.replacen(
            "ent--49a6a66e-c028-567a-a6a9-062d5713fd18",
            UNKNOWN_ENTITY,
            1,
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
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli-score");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let incident =
        fs::read_to_string(repo().join("schemas/udm/v1/examples/incident.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&incident).unwrap();
    let good = root.join("good.ndjson");
    fs::write(&good, format!("{value}\n")).unwrap();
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
    assert_eq!(printed["report_version"], "1");
    assert_eq!(printed["passed"], true);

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
    fs::write(&bad, "{\"id\": \"inc--nope\"}\n").unwrap();
    let (code, _) = cli(&[
        "score",
        "--scenarios",
        scenarios,
        "--predictions",
        bad.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "an invalid prediction is an input error");
}
