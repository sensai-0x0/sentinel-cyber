//! The Rust UDM types conform to `schemas/udm/v1/udm.schema.json`.
//!
//! Every example and every reference-scenario line parses into its type, re-serialises to
//! exactly the original JSON, and the re-serialised value validates against the schema.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};

use jsonschema::Validator;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use sentinel_core::UDM_VERSION;
use sentinel_core::udm::{
    AnalysisNote, Entity, Event, Finding, Incident, Indicator, LogEvent, Scenario, check_wire,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn schema() -> Value {
    let text = fs::read_to_string(repo().join("schemas/udm/v1/udm.schema.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A validator for one `$defs` type: the bundle with a root `$ref` to that definition.
fn validator(def: &str) -> Validator {
    let mut bundle = schema();
    assert!(bundle["$defs"].get(def).is_some(), "no $defs/{def}");
    bundle
        .as_object_mut()
        .unwrap()
        .insert("$ref".into(), Value::String(format!("#/$defs/{def}")));
    jsonschema::options()
        .should_validate_formats(true)
        .build(&bundle)
        .unwrap()
}

/// Parse into `T`, re-serialise, compare to the original, validate against `$defs/<def>`.
fn round_trip<T: DeserializeOwned + Serialize>(def: &str, original: &Value, origin: &str) -> T {
    let parsed: T = serde_json::from_value(original.clone())
        .unwrap_or_else(|e| panic!("{origin}: does not parse as {def}: {e}"));
    let reserialised = serde_json::to_value(&parsed).unwrap();
    assert_eq!(
        &reserialised, original,
        "{origin}: {def} does not round-trip"
    );
    let errors: Vec<String> = validator(def)
        .iter_errors(&reserialised)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{origin}: {def} invalid: {errors:#?}");
    parsed
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn example(name: &str) -> (Value, String) {
    let path = repo().join("schemas/udm/v1/examples").join(name);
    (read_json(&path), path.display().to_string())
}

#[test]
fn examples_round_trip_and_validate() {
    let (v, o) = example("log-event.json");
    round_trip::<LogEvent>("LogEvent", &v, &o);
    let (v, o) = example("event.json");
    round_trip::<Event>("Event", &v, &o);
    let (v, o) = example("entity.json");
    round_trip::<Entity>("Entity", &v, &o);
    let (v, o) = example("finding.json");
    round_trip::<Finding>("Finding", &v, &o);
    let (v, o) = example("indicator.json");
    round_trip::<Indicator>("Indicator", &v, &o);
    let (v, o) = example("analysis-note.json");
    round_trip::<AnalysisNote>("AnalysisNote", &v, &o);
    let (v, o) = example("scenario.json");
    round_trip::<Scenario>("Scenario", &v, &o);
    let (v, o) = example("incident.json");
    let incident: Incident = round_trip("Incident", &v, &o);
    round_trip::<Incident>("WireIncident", &v, &o);
    assert_eq!(check_wire(&incident), []);
}

#[test]
fn every_example_file_is_covered() {
    let dir = repo().join("schemas/udm/v1/examples");
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "analysis-note.json",
            "entity.json",
            "event.json",
            "finding.json",
            "incident.json",
            "indicator.json",
            "log-event.json",
            "scenario.json",
        ],
        "a new example needs a round-trip assertion above"
    );
}

fn ndjson(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn check_ndjson<T: DeserializeOwned + Serialize>(
    dir: &Path,
    file: Option<&String>,
    def: &str,
) -> usize {
    let Some(file) = file else { return 0 };
    let path = dir.join(file);
    let lines = ndjson(&path);
    for (n, line) in lines.iter().enumerate() {
        round_trip::<T>(def, line, &format!("{}:{}", path.display(), n + 1));
    }
    lines.len()
}

#[test]
fn scenario_files_round_trip_and_validate() {
    let root = repo().join("siem/incoming/synthetic/scenarios");
    let mut scenarios = 0;
    for entry in fs::read_dir(&root).unwrap() {
        let dir = entry.unwrap().path();
        let manifest = dir.join("scenario.json");
        if !manifest.is_file() {
            continue;
        }
        scenarios += 1;
        let scenario: Scenario = round_trip(
            "Scenario",
            &read_json(&manifest),
            &manifest.display().to_string(),
        );
        let f = &scenario.files;
        let total = check_ndjson::<LogEvent>(&dir, f.logs.as_ref(), "LogEvent")
            + check_ndjson::<Event>(&dir, f.events.as_ref(), "Event")
            + check_ndjson::<Entity>(&dir, f.entities.as_ref(), "Entity")
            + check_ndjson::<Indicator>(&dir, f.indicators.as_ref(), "Indicator");
        assert!(total > 0, "{}: no data lines", dir.display());
    }
    assert!(scenarios > 0, "no scenarios under {}", root.display());
}

#[test]
fn unknown_fields_are_rejected() {
    let (mut v, _) = example("event.json");
    v["surprise"] = Value::Bool(true);
    assert!(serde_json::from_value::<Event>(v).is_err());

    let (mut v, _) = example("incident.json");
    v["events"][0]["entities"][0]["weight"] = Value::from(1);
    assert!(serde_json::from_value::<Incident>(v).is_err());
}

#[test]
fn rust_rejects_what_the_schema_rejects_for_typed_fields() {
    let event = validator("Event");
    let cases = [
        ("udm_version", Value::from("2")),
        ("id", Value::from("evt--not-a-uuid")),
        ("timestamp", Value::from("2026-11-20T09:12:03+01:00")),
        ("category", Value::from("telepathy")),
        (
            "source_log",
            Value::from("evt--9e321644-213a-567a-b8af-4a0736790246"),
        ),
    ];
    for (field, bad) in cases {
        let (mut v, _) = example("event.json");
        v[field] = bad;
        assert!(!event.is_valid(&v), "schema accepts bad {field}");
        assert!(
            serde_json::from_value::<Event>(v).is_err(),
            "Rust accepts bad {field}"
        );
    }
    let (mut v, _) = example("finding.json");
    v["confidence"] = Value::from(1.5);
    assert!(serde_json::from_value::<Finding>(v.clone()).is_err());
    v["confidence"] = Value::from(0.5);
    v["techniques"] = serde_json::json!(["T1003.1"]);
    assert!(serde_json::from_value::<Finding>(v).is_err());
}

#[test]
fn udm_version_constant_matches_schema() {
    assert_eq!(schema()["$defs"]["UdmVersion"]["const"], UDM_VERSION);
}
