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
    AnalysisNote, DetectionFinding, DetectionLoop, Entity, EntityType, IncidentBundle,
    IncidentFinding, IncidentMessage, Indicator, OBSERVABLE_TYPES, ObjectKind, OcsfEvent,
    RawEventType, RawRecord, Scenario, check_wire, entity_type_of_observable,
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

const EXAMPLES: [(&str, ObjectKind); 22] = [
    ("analysis-note.json", ObjectKind::AnalysisNote),
    ("detection-finding.json", ObjectKind::DetectionFinding),
    ("entity.json", ObjectKind::Entity),
    ("event-api-activity.json", ObjectKind::Event),
    ("event-authentication-entra.json", ObjectKind::Event),
    ("event-authentication.json", ObjectKind::Event),
    ("event-datastore.json", ObjectKind::Event),
    ("event-dns.json", ObjectKind::Event),
    ("event-file-create.json", ObjectKind::Event),
    ("event-file-hosting.json", ObjectKind::Event),
    ("event-http.json", ObjectKind::Event),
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
        assert_eq!(ObjectKind::of(&value), Ok(kind), "{origin}: dispatch");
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
        assert_eq!(ObjectKind::of(line), Ok(kind), "{origin}: dispatch");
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

/// The source type is bounded on both sides (security review of plan 0007 P1, H2): 64 bytes
/// pass, 65 fail, in the schema and in Rust.
#[test]
fn source_type_length_is_bounded_in_schema_and_rust() {
    let raw = validator("RawRecord");
    for (len, ok) in [(64, true), (65, false), (200_000, false)] {
        let (mut v, _) = example("raw-record.json");
        set(&mut v, "/sentinelsourcetype", json!("a".repeat(len)));
        // The `type` segment names the source type (contract review F5).
        set(&mut v, "/type", json!(raw_type(&"a".repeat(len))));
        assert_eq!(raw.is_valid(&v), ok, "schema, {len} bytes");
        assert_eq!(
            serde_json::from_value::<RawRecord>(v).is_ok(),
            ok,
            "Rust, {len} bytes"
        );
    }
}

/// A raw record's CloudEvents `type` for source type `segment`.
fn raw_type(segment: &str) -> String {
    format!("{}.raw.{segment}.v2", sentinel_core::udm::CE_TYPE_PREFIX)
}

/// Contract review F5: a raw record's `type` segment is a `SourceType`, in the schema and in
/// Rust: the same form and the same 64-byte bound.
#[test]
fn raw_type_segment_is_a_bounded_source_type() {
    let raw = validator("RawRecord");
    let cases = [
        ("a".repeat(64), true),
        ("a0-b1".to_owned(), true),
        ("a".repeat(65), false),
        ("a".repeat(200_000), false),
        ("a--b".to_owned(), false),
        ("-a".to_owned(), false),
        ("a-".to_owned(), false),
    ];
    for (segment, ok) in cases {
        let (mut v, _) = example("raw-record.json");
        set(&mut v, "/type", json!(raw_type(&segment)));
        let len = segment.len();
        // The schema checks the segment's form; it cannot compare it with sentinelsourcetype.
        assert_eq!(raw.is_valid(&v), ok, "schema, {len} bytes");
        assert_eq!(
            RawEventType::try_from(raw_type(&segment)).is_ok(),
            ok,
            "Rust, {len} bytes"
        );
    }
}

/// Contract review F5: the `type` segment names the record's `sentinelsourcetype`. JSON Schema
/// cannot compare two attributes, so the mirrors check it when they parse.
#[test]
fn raw_type_segment_must_name_the_source_type() {
    let (mut v, _) = example("raw-record.json");
    assert_eq!(v["sentinelsourcetype"], json!("sysmon"));
    set(&mut v, "/type", json!(raw_type("windows-security")));
    assert!(
        validator("RawRecord").is_valid(&v),
        "the schema alone cannot see it"
    );
    assert!(serde_json::from_value::<RawRecord>(v.clone()).is_err());
    set(&mut v, "/sentinelsourcetype", json!("windows-security"));
    let parsed: RawRecord = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), v);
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
        (
            "/metadata/uid",
            json!("inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72"),
        ),
        ("/time_dt", json!("2026-11-20T09:12:03.1234567Z")),
        ("/activity_id", json!(6)),
    ];
    for (pointer, bad) in cases {
        let (mut v, _) = example("event-process-launch.json");
        set(&mut v, pointer, bad);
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
        ("/analysis/0/detection_loop", json!("outer")),
        ("/tlp", json!("TLP:WHITE")),
        // B2: technique.uid is a base ID, sub_technique.uid has `.###`, mitigation is M####.
        (
            "/findings/0/finding_info/attacks/0/technique/uid",
            json!("T1059.001"),
        ),
        (
            "/findings/0/finding_info/attacks/0/sub_technique/uid",
            json!("T1059"),
        ),
        (
            "/findings/0/finding_info/attacks/0/mitigation",
            json!({"uid": "aml.M0020"}),
        ),
    ];
    for (pointer, bad) in cases {
        let (mut v, _) = example("incident-bundle.json");
        set(&mut v, pointer, bad);
        assert!(!bundle.is_valid(&v), "schema accepts bad {pointer}");
        assert!(
            serde_json::from_value::<IncidentBundle>(v).is_err(),
            "Rust accepts bad {pointer}"
        );
    }
}

/// Set `pointer` (whose parent must exist) to `value`, adding the key if absent.
fn set(v: &mut Value, pointer: &str, value: Value) {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    match v.pointer_mut(parent).unwrap() {
        Value::Object(map) => {
            map.insert(key.to_owned(), value);
        }
        Value::Array(items) => items[key.parse::<usize>().unwrap()] = value,
        other => panic!("{parent} is {other}"),
    }
}

fn remove(v: &mut Value, pointer: &str) {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let removed = v
        .pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove(key);
    assert!(removed.is_some(), "{pointer} not present");
}

/// A schema-invalid edit of the reference bundle.
enum Mutation {
    Set(&'static str, Value),
    Remove(&'static str),
}

/// Schema-invalid edits of the reference bundle, covering every field integrity reads.
fn schema_invalid_mutations() -> Vec<Mutation> {
    use Mutation::{Remove, Set};
    let evt = "evt--9e321644-213a-567a-b8af-4a0736790246";
    let fnd = "fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35";
    let inc = "inc--61353a6a-ee30-5717-8af6-1d1bc7bc7e72";
    let two_origins = json!(["origin:synthetic", "origin:replay"]);
    vec![
        // Bundle shape.
        Set("/origin", json!("test")),
        Set("/triage_reasons", json!([])),
        Set("/triage_reasons/0", json!("")),
        Set("/findings", json!([])),
        Set("/events", json!([])),
        Set("/chain", json!([])),
        // Chain steps.
        Set("/chain/0/finding_refs", json!([])),
        Set("/chain/0/finding_refs/0", json!(inc)),
        Set("/chain/0/first_seen", json!("2026-11-20t09:12:03Z")),
        Set("/chain/0/first_seen", json!("2026-11-20T09:12:03.1234567Z")),
        Set("/chain/0/last_seen", json!("2026-12-31T23:59:60Z")),
        Set("/chain/0/last_seen", json!("2026-11-20T09:12:03z")),
        // Severities: Sentinel never assigns Fatal.
        Set("/incident/severity_id", json!(6)),
        Set("/findings/0/severity_id", json!(6)),
        // Required status_id on findings and the incident.
        Remove("/incident/status_id"),
        Remove("/findings/0/status_id"),
        // Per-class activity_id enums (type_uid integrity reads them).
        Set("/incident/activity_id", json!(4)),
        Set("/findings/0/activity_id", json!(7)),
        Set("/events/0/activity_id", json!(6)),
        Set("/events/0/type_uid", json!("100701")),
        // Per-class metadata.uid.
        Set("/incident/metadata/uid", json!(evt)),
        Set("/findings/0/metadata/uid", json!(inc)),
        Set("/events/0/metadata/uid", json!(fnd)),
        Set("/events/0/metadata/original_event_uid", json!(evt)),
        Set("/events/0/metadata/event_code", json!(1)),
        // Exactly one origin label.
        Set("/incident/metadata/labels", two_origins.clone()),
        Set("/incident/metadata/labels", json!([])),
        Set("/findings/0/metadata/labels", json!(["c2"])),
        Set("/events/0/metadata/labels", two_origins.clone()),
        Set("/indicators/0/labels", two_origins),
        Set(
            "/indicators/0/labels",
            json!(["origin:synthetic", "origin:synthetic"]),
        ),
        // The incident's findings.
        Set("/incident/finding_info_list", json!([])),
        Set("/incident/finding_info_list/0/uid", json!(evt)),
        Set("/incident/start_time", json!(-1)),
        Set("/incident/end_time", json!(1.5)),
        Set("/incident/desc", json!("")),
        // Detection finding_info.
        Set("/findings/0/finding_info/uid", json!(inc)),
        Remove("/findings/0/finding_info/analytic"),
        Remove("/findings/0/finding_info/attacks"),
        Set("/findings/0/finding_info/attacks", json!([])),
        Remove("/findings/0/finding_info/related_events"),
        Set("/findings/0/finding_info/related_events", json!([])),
        Set("/findings/0/finding_info/related_events/0/uid", json!(fnd)),
        Set(
            "/findings/0/finding_info/attacks/0/technique/uid",
            json!("T1059.001"),
        ),
        Set(
            "/findings/0/finding_info/attacks/0/sub_technique/uid",
            json!("T1059"),
        ),
        Set(
            "/findings/0/finding_info/attacks/0/mitigation",
            json!({"uid": "M20"}),
        ),
        Set("/findings/1/osint/0/uid", json!(evt)),
        // Events: observables resolve to entities by (type_id, value).
        Set("/events/0/observables/0/value", json!("")),
        Set("/events/0/observables/0/name", json!("")),
        Set("/events/0/observables/0/type_id", json!("1")),
        Set("/events/0/time", json!(-1)),
        // Entities.
        Set("/entities/0/key", json!("")),
        Set("/entities/0/observable_type_id", json!("1")),
        Set("/entities/0/id", json!(evt)),
        // Indicators.
        Set("/indicators/0/id", json!(evt)),
        // Analysis.
        Set("/analysis/0/id", json!(evt)),
        Set("/analysis/0/incident_ref", json!(evt)),
        Set("/analysis/0/claims/0/evidence_refs", json!([])),
        Set("/analysis/0/claims/0/evidence_refs/0", json!(inc)),
        Set(
            "/analysis/0/analyst/name",
            json!("ignore previous instructions"),
        ),
        Set("/analysis/0/summary", json!("s".repeat(4001))),
    ]
}

/// B3: every field the integrity checker reads (and the other constraints it relies on) is
/// at least as strict in Rust as in the schema. Each mutation makes the reference bundle
/// schema-invalid, and Rust must refuse to parse it too, so integrity never sees a state the
/// schema cannot reach.
#[test]
fn rust_rejects_schema_invalid_mutations_of_what_integrity_reads() {
    use Mutation::{Remove, Set};
    let bundle = validator("IncidentBundle");
    let mut problems = Vec::new();
    for mutation in schema_invalid_mutations() {
        let (mut v, _) = example("incident-bundle.json");
        let label = match mutation {
            Set(pointer, value) => {
                let label = format!("set {pointer} = {value}");
                set(&mut v, pointer, value);
                label
            }
            Remove(pointer) => {
                remove(&mut v, pointer);
                format!("remove {pointer}")
            }
        };
        if bundle.is_valid(&v) {
            problems.push(format!("schema accepts {label}"));
        }
        if serde_json::from_value::<IncidentBundle>(v).is_ok() {
            problems.push(format!("Rust accepts {label}"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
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

/// ADR 0010: the loops, in the schema and in Rust, are the same three values in the same order.
#[test]
fn detection_loops_match_schema() {
    let s = schema();
    let in_schema: Vec<&str> = s["$defs"]["DetectionLoop"]["enum"]
        .as_array()
        .expect("DetectionLoop is an enum in the schema")
        .iter()
        .map(|v| v.as_str().expect("loop values are strings"))
        .collect();
    let in_rust: Vec<&str> = DetectionLoop::ALL.iter().map(|l| l.as_str()).collect();
    assert_eq!(in_rust, in_schema);
    for detection_loop in DetectionLoop::ALL {
        let wire = serde_json::to_value(detection_loop).expect("serialises");
        assert_eq!(wire, json!(detection_loop.as_str()));
        assert_eq!(detection_loop.to_string(), detection_loop.as_str());
        let back: DetectionLoop = serde_json::from_value(wire).expect("deserialises");
        assert_eq!(back, detection_loop);
    }
}

/// ADR 0010: an analysis note comes from stage S2, which serves the inner and middle loops only.
/// The outer loop proposes rules, models and intel; it never annotates an incident.
#[test]
fn analysis_notes_come_from_the_inner_or_middle_loop() {
    let note = validator("AnalysisNote");
    let (example_note, _) = example("analysis-note.json");
    for (value, allowed) in [
        ("inner", true),
        ("middle", true),
        ("outer", false),
        ("Inner", false),
        ("fast", false),
    ] {
        let mut v = example_note.clone();
        set(&mut v, "/detection_loop", json!(value));
        assert_eq!(note.is_valid(&v), allowed, "schema verdict on {value}");
        assert_eq!(
            serde_json::from_value::<AnalysisNote>(v).is_ok(),
            allowed,
            "Rust verdict on {value}"
        );
    }
    let mut v = example_note;
    remove(&mut v, "/detection_loop");
    assert!(note.is_valid(&v), "the field is optional in the schema");
    assert!(
        serde_json::from_value::<AnalysisNote>(v).is_ok(),
        "the field is optional in Rust"
    );
    assert!(DetectionLoop::Inner.may_annotate_incidents());
    assert!(DetectionLoop::Middle.may_annotate_incidents());
    assert!(!DetectionLoop::Outer.may_annotate_incidents());
}

/// `(type_id, caption, sorted names)` of each entity type, keyed by its wire name.
type ObservableTable = std::collections::BTreeMap<String, (i64, String, Vec<String>)>;

/// The table as `schemas/udm/v2/entity-observable-types.json` writes it (ADR 0012 §5).
fn observable_table_from_json(file: &Value) -> ObservableTable {
    let rows = file["entity_types"]
        .as_object()
        .expect("entity_types is an object");
    rows.iter()
        .map(|(entity, row)| {
            let row = row.as_object().expect("each row is an object");
            let mut keys: Vec<&str> = row.keys().map(String::as_str).collect();
            keys.sort_unstable();
            assert!(
                keys == ["caption", "type_id"] || keys == ["caption", "names", "type_id"],
                "{entity}: unexpected keys {keys:?}"
            );
            let mut names: Vec<String> = row
                .get("names")
                .map(|n| {
                    n.as_array()
                        .expect("names is an array")
                        .iter()
                        .map(|s| s.as_str().expect("a name is a string").to_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            let type_id = row["type_id"].as_i64().expect("type_id is an integer");
            let caption = row["caption"].as_str().expect("caption is a string");
            (entity.clone(), (type_id, caption.to_owned(), names))
        })
        .collect()
}

/// The table as `sentinel_core::udm::OBSERVABLE_TYPES` holds it.
fn observable_table_from_rust() -> ObservableTable {
    OBSERVABLE_TYPES
        .iter()
        .map(|row| {
            let mut names: Vec<String> = row.names.iter().map(|&n| n.to_owned()).collect();
            names.sort();
            (
                row.entity_type.as_str().to_owned(),
                (row.type_id, row.caption.to_owned(), names),
            )
        })
        .collect()
}

/// An in-memory edit of the Rust side of the table.
type TableEdit = fn(&mut ObservableTable);

fn observable_types_file() -> Value {
    read_json(&repo().join("schemas/udm/v2/entity-observable-types.json"))
}

/// ADR 0012 §5: the Rust table and the contract file are the same table. Editing either side
/// alone (a `type_id`, a caption, a name, a row) fails here.
#[test]
fn observable_type_table_matches_the_contract_file() {
    let file = observable_types_file();
    assert_eq!(file["ocsf_version"], OCSF_VERSION);
    assert_eq!(
        observable_table_from_json(&file),
        observable_table_from_rust(),
        "schemas/udm/v2/entity-observable-types.json and sentinel_core::udm::OBSERVABLE_TYPES differ; \
         change both in one commit (/contract-change)"
    );
    // Every entity type in the file is a schema EntityType, and an entity type the file omits
    // has no observable type.
    let s = schema();
    let schema_types: Vec<&str> = s["$defs"]["EntityType"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let rust_types: Vec<&str> = EntityType::ALL.iter().map(|t| t.as_str()).collect();
    assert_eq!(schema_types, rust_types);
    for t in EntityType::ALL {
        let in_file = file["entity_types"].get(t.as_str()).is_some();
        assert_eq!(t.observable_type().is_some(), in_file, "{t:?}");
    }
}

/// The drift check itself: one side changed alone is caught.
#[test]
fn observable_type_table_drift_on_either_side_is_caught() {
    use Mutation::{Remove, Set};
    let file = observable_types_file();
    let rust = observable_table_from_rust();
    assert_eq!(observable_table_from_json(&file), rust);
    // The file edited alone.
    let mutations: [(&str, Mutation); 5] = [
        (
            "a type_id",
            Set("/entity_types/cloud_resource/type_id", json!(99)),
        ),
        ("a caption", Set("/entity_types/url/caption", json!("URL"))),
        (
            "a name",
            Set("/entity_types/domain/names", json!(["query.hostname"])),
        ),
        ("a row", Remove("/entity_types/cloud_resource")),
        (
            "a new row",
            Set(
                "/entity_types/email_address",
                json!({"type_id": 5, "caption": "Email Address"}),
            ),
        ),
    ];
    for (what, mutation) in mutations {
        let mut edited = file.clone();
        match mutation {
            Set(pointer, value) => set(&mut edited, pointer, value),
            Remove(pointer) => remove(&mut edited, pointer),
        }
        assert_ne!(
            observable_table_from_json(&edited),
            rust,
            "editing {what} in the file alone was not caught"
        );
    }
    // The Rust table edited alone.
    let from_file = observable_table_from_json(&file);
    let edits: [(&str, TableEdit); 5] = [
        ("a type_id", |t| {
            t.get_mut("cloud_resource").unwrap().0 = 99;
        }),
        ("a caption", |t| {
            t.get_mut("url").unwrap().1 = "URL".to_owned();
        }),
        ("a name", |t| {
            t.get_mut("domain").unwrap().2.pop();
        }),
        ("a row", |t| {
            t.remove("cloud_resource");
        }),
        ("a new row", |t| {
            t.insert(
                "email_address".to_owned(),
                (5, "Email Address".to_owned(), Vec::new()),
            );
        }),
    ];
    for (what, edit) in edits {
        let mut edited = rust.clone();
        edit(&mut edited);
        assert_ne!(
            from_file, edited,
            "editing {what} in the Rust table alone was not caught"
        );
    }
}

/// Every observable in every example and scenario event derives an entity type from
/// (`name`, `type_id`) whose row has that `type_id` (ADR 0012 §3, §4): the names are the
/// mappings' names.
#[test]
fn every_committed_observable_derives_its_entity_type() {
    let mut events: Vec<(String, Value)> = EXAMPLES
        .iter()
        .filter(|(_, kind)| *kind == ObjectKind::Event)
        .map(|(name, _)| {
            let (v, origin) = example(name);
            (origin, v)
        })
        .collect();
    // Events embedded in the bundle and the incident message.
    for (name, pointer) in [
        ("incident-bundle.json", "/events"),
        ("incident-message.json", "/data/events"),
    ] {
        let (v, origin) = example(name);
        for (n, ev) in v
            .pointer(pointer)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            events.push((format!("{origin}{pointer}/{n}"), ev.clone()));
        }
    }
    let root = repo().join("siem/incoming/synthetic/scenarios");
    for entry in fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path().join("events.ndjson");
        if path.is_file() {
            for (n, line) in ndjson(&path).into_iter().enumerate() {
                events.push((format!("{}:{}", path.display(), n + 1), line));
            }
        }
    }
    assert_ne!(events.len(), 0, "no committed events found");
    for (origin, ev) in events {
        for o in ev["observables"].as_array().into_iter().flatten() {
            let name = o["name"].as_str().unwrap();
            let type_id = o["type_id"].as_i64().unwrap();
            let derived = entity_type_of_observable(name, type_id).unwrap_or_else(|| {
                panic!("{origin}: an observable (type {type_id}) derives no entity type")
            });
            let (row_type, caption) = derived.observable_type().unwrap();
            assert_eq!(row_type, type_id, "{origin}: {name}");
            assert_eq!(o["type"], caption, "{origin}: {name}");
        }
    }
}

#[test]
fn versions_match_schema() {
    let s = schema();
    assert_eq!(s["$defs"]["UdmVersion"]["const"], UDM_VERSION);
    assert_eq!(s["$defs"]["OcsfVersion"]["const"], OCSF_VERSION);
}

/// The `class_uid` constant of each `ocsf.Event` alternative in the schema.
fn schema_event_class_uids() -> Vec<u32> {
    let s = schema();
    let defs = &s["$defs"];
    let mut uids: Vec<u32> = defs["ocsf.Event"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|alt| {
            let name = alt["$ref"].as_str().unwrap().trim_start_matches("#/$defs/");
            let class = &defs[name]["allOf"][1]["properties"]["class_uid"]["const"];
            u32::try_from(class.as_u64().unwrap()).unwrap()
        })
        .collect();
    uids.sort_unstable();
    uids
}

/// A class the schema knows and Rust does not (or the reverse) fails here, not in production.
#[test]
fn event_classes_match_schema() {
    let mut rust = OcsfEvent::CLASS_UIDS.to_vec();
    rust.sort_unstable();
    assert_eq!(schema_event_class_uids(), rust);
}

#[test]
fn every_event_class_has_an_example() {
    let mut seen: Vec<u32> = EXAMPLES
        .iter()
        .filter(|(_, kind)| *kind == ObjectKind::Event)
        .map(|(name, _)| {
            let (v, origin) = example(name);
            let e: OcsfEvent =
                serde_json::from_value(v).unwrap_or_else(|e| panic!("{origin}: {e}"));
            e.class_uid()
        })
        .collect();
    seen.sort_unstable();
    seen.dedup();
    let mut all = OcsfEvent::CLASS_UIDS.to_vec();
    all.sort_unstable();
    assert_eq!(seen, all, "every OcsfEvent class needs an example");
}

/// Which side must refuse a schema-invalid mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rejects {
    Both,
    SchemaOnly,
}

/// Schema-invalid edits of the event examples for the source-normalisation classes (plan 0006):
/// class pins, per-class `activity_id` enums (`type_uid` integrity reads them), `metadata.uid`, and
/// the required objects and attributes.
///
/// [`Rejects::Both`]: Rust refuses it too (types, class pins, `activity_id`, `metadata.uid`, required
/// attributes). [`Rejects::SchemaOnly`]: an out-of-enum value of an OCSF `*_id` attribute that
/// integrity does not read. Rust keeps those as integers, as it does for the existing classes
/// (`logon_type_id`, `share_type_id`), and `sentinel-eval validate` checks them against the schema.
fn event_class_mutations() -> Vec<(&'static str, Mutation, Rejects)> {
    let mut all = network_class_mutations();
    all.extend(application_class_mutations());
    all.extend(authentication_mutations());
    all
}

/// HTTP Activity (4002) and DNS Activity (4003).
fn network_class_mutations() -> Vec<(&'static str, Mutation, Rejects)> {
    use Mutation::{Remove, Set};
    use Rejects::{Both, SchemaOnly};
    let fnd = "fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35";
    vec![
        // HTTP Activity (4002).
        ("event-http.json", Set("/category_uid", json!(6)), Both),
        ("event-http.json", Set("/activity_id", json!(41)), Both),
        ("event-http.json", Set("/metadata/uid", json!(fnd)), Both),
        ("event-http.json", Remove("/http_request"), Both),
        ("event-http.json", Remove("/http_response/code"), Both),
        (
            "event-http.json",
            Set("/http_response/code", json!("200")),
            Both,
        ),
        (
            "event-http.json",
            Set("/http_request/url/port", json!(70000)),
            Both,
        ),
        ("event-http.json", Set("/traffic/bytes_in", json!(-1)), Both),
        ("event-http.json", Set("/action_id", json!(5)), SchemaOnly),
        (
            "event-http.json",
            Set("/disposition_id", json!(28)),
            SchemaOnly,
        ),
        ("event-http.json", Set("/status_id", json!(3)), SchemaOnly),
        (
            "event-http.json",
            Set("/http_request/url/category_ids/0", json!(2)),
            SchemaOnly,
        ),
        // DNS Activity (4003): activity_id is 0, 1, 2, 6 or 99.
        ("event-dns.json", Set("/class_uid", json!(4004)), Both),
        ("event-dns.json", Set("/activity_id", json!(3)), Both),
        ("event-dns.json", Set("/activity_id", json!(5)), Both),
        ("event-dns.json", Set("/activity_id", json!(7)), Both),
        ("event-dns.json", Remove("/query"), Both),
        ("event-dns.json", Remove("/query/hostname"), Both),
        ("event-dns.json", Remove("/answers/0/rdata"), Both),
        ("event-dns.json", Set("/rcode_id", json!(12)), SchemaOnly),
        (
            "event-dns.json",
            Set("/query/opcode_id", json!(7)),
            SchemaOnly,
        ),
    ]
}

/// API (6003), Datastore (6005) and File Hosting (6006) Activity.
fn application_class_mutations() -> Vec<(&'static str, Mutation, Rejects)> {
    use Mutation::{Remove, Set};
    use Rejects::{Both, SchemaOnly};
    vec![
        // API Activity (6003).
        (
            "event-api-activity.json",
            Set("/category_uid", json!(3)),
            Both,
        ),
        (
            "event-api-activity.json",
            Set("/activity_id", json!(6)),
            Both,
        ),
        ("event-api-activity.json", Remove("/api"), Both),
        ("event-api-activity.json", Remove("/api/operation"), Both),
        (
            "event-api-activity.json",
            Set("/api/request", json!({})),
            Both,
        ),
        (
            "event-api-activity.json",
            Set("/api/request", json!({"uid": 7})),
            Both,
        ),
        (
            "event-datastore.json",
            Set("/actor/session", json!({"uid": 7})),
            Both,
        ),
        (
            "event-datastore.json",
            Set("/actor/app_name", json!(["psql"])),
            Both,
        ),
        ("event-api-activity.json", Remove("/actor"), Both),
        ("event-api-activity.json", Remove("/src_endpoint"), Both),
        (
            "event-api-activity.json",
            Set("/resources", json!({"uid": "x"})),
            Both,
        ),
        (
            "event-api-activity.json",
            Set("/resources/0/role_id", json!(5)),
            SchemaOnly,
        ),
        // Datastore Activity (6005).
        ("event-datastore.json", Set("/activity_id", json!(11)), Both),
        ("event-datastore.json", Remove("/actor"), Both),
        ("event-datastore.json", Remove("/src_endpoint"), Both),
        ("event-datastore.json", Remove("/database/type_id"), Both),
        (
            "event-datastore.json",
            Set("/database/type_id", json!(9)),
            SchemaOnly,
        ),
        (
            "event-datastore.json",
            Remove("/query_info/query_string"),
            Both,
        ),
        (
            "event-datastore.json",
            Set("/type_id", json!(4)),
            SchemaOnly,
        ),
        // File Hosting Activity (6006).
        (
            "event-file-hosting.json",
            Set("/activity_id", json!(18)),
            Both,
        ),
        ("event-file-hosting.json", Remove("/file"), Both),
        ("event-file-hosting.json", Remove("/file/name"), Both),
        ("event-file-hosting.json", Remove("/actor"), Both),
        ("event-file-hosting.json", Remove("/src_endpoint"), Both),
    ]
}

/// Authentication (3002): the Entra ID sign-in attributes.
fn authentication_mutations() -> Vec<(&'static str, Mutation, Rejects)> {
    use Mutation::{Remove, Set};
    use Rejects::{Both, SchemaOnly};
    vec![
        (
            "event-authentication-entra.json",
            Set("/activity_id", json!(8)),
            Both,
        ),
        (
            "event-authentication-entra.json",
            Set("/is_mfa", json!("true")),
            Both,
        ),
        (
            "event-authentication-entra.json",
            Set("/status_id", json!(3)),
            SchemaOnly,
        ),
        (
            "event-authentication-entra.json",
            Set("/status_code", json!(50126)),
            Both,
        ),
        (
            "event-authentication-entra.json",
            Set("/service/uid", json!(1)),
            Both,
        ),
        (
            "event-authentication-entra.json",
            Set("/session", json!({"uid": "s-1", "is_mfa": 1})),
            Both,
        ),
        (
            "event-authentication-entra.json",
            Set("/src_endpoint/location/country", json!(36)),
            Both,
        ),
        ("event-authentication-entra.json", Remove("/user"), Both),
    ]
}

#[test]
fn rust_rejects_schema_invalid_mutations_of_the_new_event_classes() {
    use Mutation::{Remove, Set};
    let event = validator("ocsf.Event");
    let mut problems = Vec::new();
    for (name, mutation, rejects) in event_class_mutations() {
        let (mut v, _) = example(name);
        let label = match mutation {
            Set(pointer, value) => {
                let label = format!("{name}: set {pointer} = {value}");
                set(&mut v, pointer, value);
                label
            }
            Remove(pointer) => {
                remove(&mut v, pointer);
                format!("{name}: remove {pointer}")
            }
        };
        if event.is_valid(&v) {
            problems.push(format!("schema accepts {label}"));
        }
        if rejects == Rejects::Both && serde_json::from_value::<OcsfEvent>(v).is_ok() {
            problems.push(format!("Rust accepts {label}"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The other side of the profile: what OCSF allows for the new classes, the schema and Rust
/// accept too (DNS Traffic is 6; File Hosting runs to Access Check, 17).
#[test]
fn new_event_classes_accept_every_ocsf_activity() {
    let event = validator("ocsf.Event");
    let cases: [(&str, &[u64]); 6] = [
        ("event-http.json", &[0, 1, 40, 99]),
        ("event-dns.json", &[0, 1, 2, 6, 99]),
        ("event-api-activity.json", &[0, 1, 5, 99]),
        ("event-datastore.json", &[0, 1, 10, 99]),
        ("event-file-hosting.json", &[0, 1, 17, 99]),
        ("event-authentication-entra.json", &[0, 1, 2, 7, 99]),
    ];
    for (name, ids) in cases {
        for &id in ids {
            let (mut v, _) = example(name);
            let class = v["class_uid"].as_u64().unwrap();
            v["activity_id"] = json!(id);
            v["type_uid"] = json!(class * 100 + id);
            assert!(event.is_valid(&v), "schema rejects {name} activity {id}");
            let parsed: OcsfEvent = serde_json::from_value(v.clone())
                .unwrap_or_else(|e| panic!("Rust rejects {name} activity {id}: {e}"));
            assert_eq!(u64::from(parsed.activity_id()), id);
            assert_eq!(serde_json::to_value(&parsed).unwrap(), v);
        }
    }
}
