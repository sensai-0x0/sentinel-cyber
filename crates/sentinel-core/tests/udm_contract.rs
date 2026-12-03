//! The Rust types conform to `schemas/udm/v2/udm.schema.json` (ADR 0006).
//!
//! Every example and every reference-scenario line parses into its type, re-serialises to
//! the same JSON value (lossless, including unknown OCSF/STIX attributes), and the
//! re-serialised value validates against the schema.

// Integration tests always build with cfg(test); saying so lets clippy.toml's test allowances cover helpers.
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};

use jsonschema::Validator;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use sentinel_core::udm::{
    AnalysisNote, DetectionFinding, Entity, IncidentBundle, IncidentFinding, IncidentMessage,
    Indicator, ObjectKind, OcsfEvent, RawRecord, Scenario, check_wire,
};
use sentinel_core::{OCSF_VERSION, UDM_VERSION};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn schema() -> Value {
    let text = fs::read_to_string(repo().join("schemas/udm/v2/udm.schema.json")).unwrap();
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
    let path = repo().join("schemas/udm/v2/examples").join(name);
    (read_json(&path), path.display().to_string())
}

const EXAMPLES: [(&str, ObjectKind); 15] = [
    ("analysis-note.json", ObjectKind::AnalysisNote),
    ("detection-finding.json", ObjectKind::DetectionFinding),
    ("entity.json", ObjectKind::Entity),
    ("event-authentication.json", ObjectKind::Event),
    ("event-network-open.json", ObjectKind::Event),
    ("event-process-launch.json", ObjectKind::Event),
    ("event-process-open.json", ObjectKind::Event),
    ("event-smb.json", ObjectKind::Event),
    ("event-windows-service.json", ObjectKind::Event),
    ("incident-bundle.json", ObjectKind::IncidentBundle),
    ("incident-finding.json", ObjectKind::IncidentFinding),
    ("incident-message.json", ObjectKind::IncidentMessage),
    ("raw-record.json", ObjectKind::RawRecord),
    ("scenario.json", ObjectKind::Scenario),
    ("stix-indicator.json", ObjectKind::Indicator),
];

/// Round-trip `value` as the type `kind` names.
fn round_trip_kind(kind: ObjectKind, value: &Value, origin: &str) {
    let def = kind.schema_def();
    match kind {
        ObjectKind::RawRecord => drop(round_trip::<RawRecord>(def, value, origin)),
        ObjectKind::IncidentMessage => {
            let message: IncidentMessage = round_trip(def, value, origin);
            assert_eq!(check_wire(&message.data), [], "{origin}");
        }
        ObjectKind::Event => drop(round_trip::<OcsfEvent>(def, value, origin)),
        ObjectKind::DetectionFinding => drop(round_trip::<DetectionFinding>(def, value, origin)),
        ObjectKind::IncidentFinding => drop(round_trip::<IncidentFinding>(def, value, origin)),
        ObjectKind::Indicator => drop(round_trip::<Indicator>(def, value, origin)),
        ObjectKind::IncidentBundle => {
            let bundle: IncidentBundle = round_trip(def, value, origin);
            round_trip::<IncidentBundle>("WireIncidentBundle", value, origin);
            assert_eq!(check_wire(&bundle), [], "{origin}");
        }
        ObjectKind::Entity => drop(round_trip::<Entity>(def, value, origin)),
        ObjectKind::AnalysisNote => drop(round_trip::<AnalysisNote>(def, value, origin)),
        ObjectKind::Scenario => drop(round_trip::<Scenario>(def, value, origin)),
        other => panic!("{origin}: no round-trip for {other:?}"),
    }
}

#[test]
fn examples_round_trip_validate_and_dispatch() {
    for (name, kind) in EXAMPLES {
        let (value, origin) = example(name);
        assert_eq!(ObjectKind::of(&value), Some(kind), "{origin}: dispatch");
        round_trip_kind(kind, &value, &origin);
    }
}

#[test]
fn every_example_file_is_covered() {
    let dir = repo().join("schemas/udm/v2/examples");
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let covered: Vec<&str> = EXAMPLES.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, covered, "a new example needs an entry in EXAMPLES");
}

fn ndjson(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn check_ndjson(dir: &Path, file: Option<&String>, kind: ObjectKind) -> usize {
    let Some(file) = file else { return 0 };
    let path = dir.join(file);
    let lines = ndjson(&path);
    for (n, line) in lines.iter().enumerate() {
        let origin = format!("{}:{}", path.display(), n + 1);
        assert_eq!(ObjectKind::of(line), Some(kind), "{origin}: dispatch");
        round_trip_kind(kind, line, &origin);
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
        let total = check_ndjson(&dir, f.raw.as_ref(), ObjectKind::RawRecord)
            + check_ndjson(&dir, f.events.as_ref(), ObjectKind::Event)
            + check_ndjson(&dir, f.entities.as_ref(), ObjectKind::Entity)
            + check_ndjson(&dir, f.indicators.as_ref(), ObjectKind::Indicator);
        assert!(total > 0, "{}: no data lines", dir.display());
    }
    assert!(scenarios > 0, "no scenarios under {}", root.display());
}

#[test]
fn sentinel_owned_objects_reject_unknown_fields() {
    let cases: [(&str, &str); 5] = [
        ("incident-bundle.json", "/surprise"),
        ("incident-bundle.json", "/chain/0/surprise"),
        ("entity.json", "/surprise"),
        ("analysis-note.json", "/claims/0/surprise"),
        ("raw-record.json", "/surprise"),
    ];
    for (name, pointer) in cases {
        let (mut v, _) = example(name);
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        v.pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(key.to_owned(), Value::Bool(true));
        let kind = ObjectKind::of(&v).unwrap();
        assert!(
            !validator(kind.schema_def()).is_valid(&v),
            "schema accepts {name}{pointer}"
        );
        let parsed = match kind {
            ObjectKind::IncidentBundle => serde_json::from_value::<IncidentBundle>(v).is_ok(),
            ObjectKind::Entity => serde_json::from_value::<Entity>(v).is_ok(),
            ObjectKind::AnalysisNote => serde_json::from_value::<AnalysisNote>(v).is_ok(),
            ObjectKind::RawRecord => serde_json::from_value::<RawRecord>(v).is_ok(),
            other => panic!("{other:?}"),
        };
        assert!(!parsed, "Rust accepts unknown field {name}{pointer}");
    }
}

#[test]
fn ocsf_and_stix_objects_keep_unknown_attributes() {
    let (mut bundle, _) = example("incident-bundle.json");
    let additions = [
        ("/incident", "future_attr"),
        ("/incident/metadata", "tenant_uid"),
        ("/findings/0/finding_info", "src_url"),
        ("/findings/1/osint/0", "kill_chain"),
        ("/events/0/process/parent_process", "integrity"),
        ("/events/1/connection_info", "boundary_id"),
        ("/events/0/observables/0", "reputation"),
        ("/indicators/0", "x_opencti_score"),
    ];
    for (n, (pointer, key)) in additions.iter().enumerate() {
        bundle
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert((*key).to_owned(), json!({"n": n, "list": [1, "two"]}));
    }
    let v = validator("IncidentBundle");
    assert!(v.is_valid(&bundle), "schema keeps OCSF/STIX open");
    let parsed: IncidentBundle = serde_json::from_value(bundle.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), bundle);
    assert_eq!(check_wire(&parsed), []);
}

#[test]
fn rust_rejects_what_the_schema_rejects_for_typed_fields() {
    let event = validator("ocsf.Event");
    let cases = [
        ("/metadata/version", json!("1.9.0")),
        ("/class_uid", json!(1008)),
        ("/category_uid", json!(4)),
        ("/time", json!(-1)),
        ("/time_dt", json!("2026-11-20T09:12:03+01:00")),
        ("/severity_id", json!(7)),
        ("/metadata/original_event_uid", json!(5)),
    ];
    for (pointer, bad) in cases {
        let (mut v, _) = example("event-process-launch.json");
        *v.pointer_mut(pointer).unwrap() = bad;
        assert!(!event.is_valid(&v), "schema accepts bad {pointer}");
        assert!(
            serde_json::from_value::<OcsfEvent>(v).is_err(),
            "Rust accepts bad {pointer}"
        );
    }
    let bundle = validator("IncidentBundle");
    let cases = [
        ("/udm_version", json!("1")),
        ("/id", json!("inc--not-a-uuid")),
        ("/chain/0/technique", json!("T1059.1")),
        ("/chain/0/tactic/uid", json!("XAML.TA0002")),
        ("/findings/0/class_uid", json!(2005)),
        (
            "/findings/1/osint/0/uid",
            json!("ind--ea041832-7ba2-5fe8-bba7-e21c33a5c993"),
        ),
        ("/analysis/0/claims/0/confidence", json!(1.5)),
        ("/tlp", json!("TLP:WHITE")),
    ];
    for (pointer, bad) in cases {
        let (mut v, _) = example("incident-bundle.json");
        *v.pointer_mut(pointer).unwrap() = bad;
        assert!(!bundle.is_valid(&v), "schema accepts bad {pointer}");
        assert!(
            serde_json::from_value::<IncidentBundle>(v).is_err(),
            "Rust accepts bad {pointer}"
        );
    }
}

#[test]
fn atlas_ids_are_accepted_where_the_schema_accepts_them() {
    let (mut v, _) = example("incident-bundle.json");
    v["chain"][0]["technique"] = json!("AML.T0051.001");
    v["chain"][0]["tactic"]["uid"] = json!("AML.TA0005");
    assert!(validator("IncidentBundle").is_valid(&v));
    assert!(serde_json::from_value::<IncidentBundle>(v).is_ok());
    let (mut s, _) = example("scenario.json");
    s["atlas_version"] = json!("2026.11");
    s["expected_incidents"][0]["techniques"][0] = json!("AML.T0051.001");
    round_trip::<Scenario>("Scenario", &s, "scenario with ATLAS");
}

#[test]
fn versions_match_schema() {
    let s = schema();
    assert_eq!(s["$defs"]["UdmVersion"]["const"], UDM_VERSION);
    assert_eq!(s["$defs"]["OcsfVersion"]["const"], OCSF_VERSION);
}
