//! `sentinel-eval validate`: schema, integrity and scenario referential checks.
//!
//! Each object's type comes from the schema's dispatch rule ([`ObjectKind::of`]). Schema-valid
//! objects are also parsed into the Rust types (a disagreement means the mirror drifted from
//! the schema). Deterministic IDs are re-derived (a `RawRecord` from its `subject`, an event
//! from its `metadata.original_event_uid`). Bundles, and the bundle inside an
//! `IncidentMessage`, go through [`check_integrity`]. A directory holding a `scenario.json`
//! whose `name` matches the directory is a scenario directory and gets cross-file checks.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use sentinel_core::udm::{
    BenignRef, EventId, IncidentMessage, IntegrityViolation, KindError, ObjectKind, OcsfEvent,
    RawRecord, ResolutionKey, Scenario, check_integrity, ids,
};

use crate::load::{self, Format, Obj, id_of, kind_of, read_lines};
use crate::text::sanitise;
use crate::{EvalError, UdmSchema};

/// One problem found in the data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub path: PathBuf,
    pub line: usize,
    /// The ID of the object concerned, when there is one.
    pub id: Option<String>,
    pub message: String,
}

impl fmt::Display for Problem {
    /// `path:line: <id>: <message>`, with data-derived text sanitised.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}: {}",
            sanitise(&self.path.display().to_string()),
            self.line,
            sanitise(self.id.as_deref().unwrap_or("-")),
            sanitise(&self.message)
        )
    }
}

/// The outcome of a `validate` run.
#[derive(Debug, Default)]
pub struct ValidateReport {
    /// Files whose objects were validated.
    pub files: usize,
    /// UDM objects validated.
    pub objects: usize,
    /// Files skipped as not UDM.
    pub skipped: usize,
    /// Scenario directories cross-checked.
    pub scenarios: usize,
    pub problems: Vec<Problem>,
    /// Informational notes (skipped files, standalone scenario examples).
    pub notes: Vec<String>,
}

impl ValidateReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "{}: {} problem(s); {} object(s) in {} file(s), {} scenario dir(s) cross-checked, {} file(s) skipped",
            if self.is_clean() { "OK" } else { "FAIL" },
            self.problems.len(),
            self.objects,
            self.files,
            self.scenarios,
            self.skipped
        )
    }
}

/// A parsed object and where it came from.
#[derive(Debug)]
struct Located {
    path: PathBuf,
    canon: PathBuf,
    line: usize,
    obj: Obj,
}

/// A file to validate: as the user would recognise it, and canonical for de-duplication.
#[derive(Debug)]
struct Input {
    path: PathBuf,
    canon: PathBuf,
}

/// Validate files and directories (recursively). I/O failures are errors; everything wrong
/// with the data is a [`Problem`].
pub fn validate_paths(paths: &[PathBuf], schema: &UdmSchema) -> Result<ValidateReport, EvalError> {
    let inputs = collect_inputs(paths)?;
    let mut report = ValidateReport::default();
    let mut objects: Vec<Located> = Vec::new();

    for input in &inputs {
        validate_file(input, schema, &mut report, &mut objects)?;
    }

    let by_file = index_by_file(&objects);
    for located in &objects {
        if let Obj::Scenario(scenario) = &located.obj {
            check_scenario(located, scenario, &by_file, &mut report);
        }
    }
    Ok(report)
}

fn collect_inputs(paths: &[PathBuf]) -> Result<Vec<Input>, EvalError> {
    let mut inputs = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |path: PathBuf, inputs: &mut Vec<Input>| -> Result<(), EvalError> {
        let canon = fs::canonicalize(&path).map_err(|e| EvalError::io(&path, e))?;
        if seen.insert(canon.clone()) {
            inputs.push(Input { path, canon });
        }
        Ok(())
    };
    for path in paths {
        let meta = fs::metadata(path).map_err(|e| EvalError::io(path, e))?;
        if meta.is_dir() {
            let mut found = Vec::new();
            load::walk(path, &mut found)?;
            for file in found {
                add(file, &mut inputs)?;
            }
        } else {
            add(path.clone(), &mut inputs)?;
        }
    }
    // A scenario's listed files are validated too, even if only scenario.json was named.
    let mut i = 0;
    while let Some(input) = inputs.get(i) {
        i += 1;
        if input.path.file_name().is_none_or(|n| n != "scenario.json") {
            continue;
        }
        let dir = input.path.parent().unwrap_or(Path::new(".")).to_path_buf();
        for rel in listed_files_lenient(&input.path) {
            let listed = dir.join(&rel);
            if load::is_contained(&rel) && listed.is_file() {
                add(listed, &mut inputs)?;
            }
        }
    }
    Ok(inputs)
}

/// The `files` of a scenario.json, read without validation (it is validated later).
fn listed_files_lenient(path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    value
        .get("files")
        .and_then(serde_json::Value::as_object)
        .map(|files| {
            files
                .values()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn problem(path: &Path, line: usize, id: Option<&str>, message: impl Into<String>) -> Problem {
    Problem {
        path: path.to_path_buf(),
        line,
        id: id.map(str::to_owned),
        message: message.into(),
    }
}

fn validate_file(
    input: &Input,
    schema: &UdmSchema,
    report: &mut ValidateReport,
    objects: &mut Vec<Located>,
) -> Result<(), EvalError> {
    let path = &input.path;
    let Some(format) = Format::of(path) else {
        report.skipped += 1;
        report.notes.push(format!(
            "{}: skipped (not a .json or .ndjson file)",
            path.display()
        ));
        return Ok(());
    };
    let lines = read_lines(path, format)?;
    let any_udm = lines
        .iter()
        // An envelope of unknown type is still an envelope: report it, do not skip the file.
        .any(|l| {
            l.value
                .as_ref()
                .is_ok_and(|v| !matches!(kind_of(v), Err(KindError::NotCanonical)))
        });
    let any_broken = lines.iter().any(|l| l.value.is_err());
    if !any_udm && !any_broken {
        report.skipped += 1;
        report.notes.push(format!(
            "{}: skipped (no object matches the schema's dispatch rule)",
            path.display()
        ));
        return Ok(());
    }
    report.files += 1;
    for l in lines {
        let value = match l.value {
            Ok(value) => value,
            Err(message) => {
                report.problems.push(problem(path, l.line, None, message));
                continue;
            }
        };
        let id = id_of(&value).map(str::to_owned);
        let kind = match kind_of(&value) {
            Ok(kind) => kind,
            Err(KindError::UnknownEnvelopeType) => {
                report.problems.push(problem(
                    path,
                    l.line,
                    id.as_deref(),
                    "unknown envelope type (CloudEvents type is neither a raw record nor an incident message)",
                ));
                continue;
            }
            Err(_) => {
                report.problems.push(problem(
                    path,
                    l.line,
                    id.as_deref(),
                    "not a canonical-model object (matches no type in the schema's dispatch rule)",
                ));
                continue;
            }
        };
        report.objects += 1;
        let def = kind.schema_def();
        let errors = schema.errors(def, &value);
        if !errors.is_empty() {
            for error in errors {
                report.problems.push(problem(
                    path,
                    l.line,
                    id.as_deref(),
                    format!("schema {def}: {error}"),
                ));
            }
            continue;
        }
        match Obj::parse(kind, value) {
            Err(e) => report.problems.push(problem(
                path,
                l.line,
                id.as_deref(),
                format!("schema-valid {def} rejected by the Rust types (mirror drift): {e}"),
            )),
            Ok(obj) => {
                for message in object_problems(&obj) {
                    report
                        .problems
                        .push(problem(path, l.line, id.as_deref(), message));
                }
                objects.push(Located {
                    path: path.clone(),
                    canon: input.canon.clone(),
                    line: l.line,
                    obj,
                });
            }
        }
    }
    Ok(())
}

/// Checks on one parsed object: deterministic IDs and bundle integrity.
fn object_problems(obj: &Obj) -> Vec<String> {
    match obj {
        Obj::Raw(raw) => raw_record_problems(raw),
        Obj::Event(event) => event_problems(event),
        Obj::Bundle(bundle) => check_integrity(bundle)
            .iter()
            .map(IntegrityViolation::as_reason)
            .collect(),
        Obj::Message(message) => message_problems(message),
        Obj::DetectionFinding(_)
        | Obj::IncidentFinding(_)
        | Obj::Indicator(_)
        | Obj::Entity(_)
        | Obj::Analysis(_)
        | Obj::Scenario(_) => Vec::new(),
    }
}

/// A `RawRecord`'s `id` is `log_id(index, document id)` of its `subject` (ADR 0006).
fn raw_record_problems(raw: &RawRecord) -> Vec<String> {
    match raw.subject.split_once('/') {
        None => vec!["subject is not <index>/<document id>".to_owned()],
        Some((index, document)) => {
            let expected = ids::log_id(index, document);
            if expected == raw.id {
                Vec::new()
            } else {
                vec![format!(
                    "id is not the deterministic log_id of subject ({expected})"
                )]
            }
        }
    }
}

/// An event normalised from a raw record has `metadata.uid` = `event_id_from_log` of
/// `metadata.original_event_uid` (ADR 0003): that is how `raw_refs` resolve to events.
fn event_problems(event: &OcsfEvent) -> Vec<String> {
    let metadata = &event.base().metadata;
    match &metadata.original_event_uid {
        Some(log) if ids::event_id_from_log(log) != metadata.uid => vec![format!(
            "metadata.uid is not event_id_from_log(metadata.original_event_uid) ({})",
            ids::event_id_from_log(log)
        )],
        _ => Vec::new(),
    }
}

/// The message envelope agrees with its bundle, and the bundle is closed under reference.
fn message_problems(message: &IncidentMessage) -> Vec<String> {
    let bundle = &message.data;
    let mut out = Vec::new();
    if message.id != bundle.id {
        out.push(format!("id is not the bundle id {}", bundle.id));
    }
    if message.sentinelorigin != bundle.origin {
        out.push(format!(
            "sentinelorigin {} is not the bundle origin {}",
            message.sentinelorigin.as_str(),
            bundle.origin.as_str()
        ));
    }
    out.extend(
        check_integrity(bundle)
            .iter()
            .map(IntegrityViolation::as_reason),
    );
    out
}

fn index_by_file(objects: &[Located]) -> HashMap<&Path, Vec<&Located>> {
    let mut map: HashMap<&Path, Vec<&Located>> = HashMap::new();
    for located in objects {
        map.entry(located.canon.as_path())
            .or_default()
            .push(located);
    }
    map
}

/// The objects of one listed scenario file, by its `files` key.
#[derive(Debug, Default)]
struct Listed<'a> {
    present: bool,
    rel: String,
    objects: Vec<&'a Located>,
}

impl Listed<'_> {
    fn ids(&self) -> HashSet<&str> {
        self.objects.iter().map(|o| o.obj.id()).collect()
    }

    fn describe(&self, key: &str) -> String {
        if self.present {
            self.rel.clone()
        } else {
            format!("(no files.{key} listed)")
        }
    }
}

/// The scenario's four listed files, resolved to the objects validated from them.
struct ScenarioFiles<'a> {
    raw: Listed<'a>,
    events: Listed<'a>,
    entities: Listed<'a>,
    indicators: Listed<'a>,
}

fn listed_files<'a>(
    at: &Located,
    scenario: &Scenario,
    by_file: &HashMap<&Path, Vec<&'a Located>>,
    problems: &mut Vec<Problem>,
) -> ScenarioFiles<'a> {
    let sid = Some(scenario.id.as_str());
    let dir = at.path.parent().unwrap_or(Path::new("."));
    let files = &scenario.files;
    let mut resolve = |key: &str, rel: Option<&String>, expected: ObjectKind| {
        let mut entry = Listed::default();
        let Some(rel) = rel else {
            return entry;
        };
        entry.rel.clone_from(rel);
        entry.present = true;
        if !load::is_contained(rel) {
            problems.push(problem(
                &at.path,
                at.line,
                sid,
                format!("files.{key}: {rel} must be a relative path inside the scenario directory"),
            ));
        } else if let Ok(canon) = fs::canonicalize(dir.join(rel)) {
            if Format::of(&canon).is_none() {
                problems.push(problem(
                    &at.path,
                    at.line,
                    sid,
                    format!("files.{key}: {rel} is not a .json or .ndjson file"),
                ));
            }
            for o in by_file.get(canon.as_path()).into_iter().flatten() {
                if o.obj.kind() == expected {
                    entry.objects.push(o);
                } else {
                    problems.push(problem(
                        &o.path,
                        o.line,
                        Some(o.obj.id()),
                        format!(
                            "files.{key} must hold {} objects, found a {}",
                            expected.schema_def(),
                            o.obj.kind().schema_def()
                        ),
                    ));
                }
            }
        } else {
            problems.push(problem(
                &at.path,
                at.line,
                sid,
                format!("files.{key}: {rel} does not exist"),
            ));
        }
        entry
    };
    ScenarioFiles {
        raw: resolve("raw", files.raw.as_ref(), ObjectKind::RawRecord),
        events: resolve("events", files.events.as_ref(), ObjectKind::Event),
        entities: resolve("entities", files.entities.as_ref(), ObjectKind::Entity),
        indicators: resolve(
            "indicators",
            files.indicators.as_ref(),
            ObjectKind::Indicator,
        ),
    }
}

fn check_scenario(
    at: &Located,
    scenario: &Scenario,
    by_file: &HashMap<&Path, Vec<&Located>>,
    report: &mut ValidateReport,
) {
    let dir = at.path.parent().unwrap_or(Path::new("."));
    if dir
        .file_name()
        .is_none_or(|n| n.to_string_lossy() != scenario.name.as_str())
    {
        report.notes.push(format!(
            "{}: scenario name differs from its directory; treated as a standalone example \
             (no cross-file checks)",
            at.path.display()
        ));
        return;
    }
    report.scenarios += 1;
    let mut problems = Vec::new();
    let files = listed_files(at, scenario, by_file, &mut problems);
    duplicate_ids(at, scenario, &files, &mut problems);
    event_references(&files, &mut problems);
    ground_truth(at, scenario, &files, &mut problems);
    report.problems.extend(problems);
}

/// No ID appears twice across the scenario and its files.
fn duplicate_ids(
    at: &Located,
    scenario: &Scenario,
    files: &ScenarioFiles<'_>,
    problems: &mut Vec<Problem>,
) {
    let mut first: HashMap<&str, &Located> = HashMap::new();
    first.insert(scenario.id.as_str(), at);
    for o in [
        &files.raw,
        &files.events,
        &files.entities,
        &files.indicators,
    ]
    .into_iter()
    .flat_map(|l| l.objects.iter().copied())
    {
        if let Some(prev) = first.get(o.obj.id()) {
            problems.push(problem(
                &o.path,
                o.line,
                Some(o.obj.id()),
                format!(
                    "duplicate id (first seen at {}:{})",
                    prev.path.display(),
                    prev.line
                ),
            ));
        } else {
            first.insert(o.obj.id(), o);
        }
    }
}

/// Each event's lineage resolves to a raw record, and each observable to an entity: the one
/// with the observable's derived entity type, `type_id` and `value` as key (ADR 0012 §4, the
/// rule of integrity's `event_entity_unresolved`).
fn event_references(files: &ScenarioFiles<'_>, problems: &mut Vec<Problem>) {
    let raw_ids = files.raw.ids();
    let entity_keys: HashSet<ResolutionKey<'_>> = files
        .entities
        .objects
        .iter()
        .filter_map(|o| match &o.obj {
            Obj::Entity(e) => Some(e.resolution_key()),
            _ => None,
        })
        .collect();
    for o in &files.events.objects {
        let Obj::Event(event) = &o.obj else { continue };
        let base = event.base();
        let at = |message: String| problem(&o.path, o.line, Some(o.obj.id()), message);
        if let Some(log) = &base.metadata.original_event_uid
            && !raw_ids.contains(log.as_str())
        {
            problems.push(at(format!(
                "metadata.original_event_uid {log} does not resolve to {}",
                files.raw.describe("raw")
            )));
        }
        // First position of each distinct (derived entity type, type_id, value). The value and
        // name are event content: name the observable's position and type, never its value or
        // name (as integrity's event_entity_unresolved does).
        let mut seen = HashSet::new();
        for (index, observable) in base.observables.iter().enumerate() {
            let resolves = observable
                .resolution_key()
                .is_some_and(|k| entity_keys.contains(&k));
            let first = seen.insert((
                observable.entity_type(),
                observable.type_id,
                observable.value.as_str(),
            ));
            if first && !resolves {
                problems.push(at(format!(
                    "observables[{index}] (type_id {}) resolves to no entity in {}",
                    observable.type_id,
                    files.entities.describe("entities")
                )));
            }
        }
    }
}

/// Expected incidents and benign references resolve, and expected and benign events do not
/// overlap.
fn ground_truth(
    at: &Located,
    scenario: &Scenario,
    files: &ScenarioFiles<'_>,
    problems: &mut Vec<Problem>,
) {
    let sid = Some(scenario.id.as_str());
    let mut at_scenario = |message: String| problems.push(problem(&at.path, at.line, sid, message));
    let raw_ids = files.raw.ids();
    let event_ids = files.events.ids();
    let entity_ids = files.entities.ids();

    let mut benign: HashSet<EventId> = HashSet::new();
    for r in &scenario.benign_refs {
        let (resolves, listed, key) = match r {
            BenignRef::Event(id) => (event_ids.contains(id.as_str()), &files.events, "events"),
            BenignRef::Raw(id) => (raw_ids.contains(id.as_str()), &files.raw, "raw"),
        };
        if !resolves {
            at_scenario(format!(
                "benign_refs {r} does not resolve to {}",
                listed.describe(key)
            ));
        }
        benign.insert(r.event_id());
    }

    for expected in &scenario.expected_incidents {
        let label = &expected.label;
        let mut expected_events: Vec<EventId> = Vec::new();
        for r in expected.event_refs.iter().flatten() {
            expected_events.push(r.clone());
            if !event_ids.contains(r.as_str()) {
                at_scenario(format!(
                    "expected incident '{label}': event_refs {r} does not resolve to {}",
                    files.events.describe("events")
                ));
            }
        }
        for r in expected.raw_refs.iter().flatten() {
            if !raw_ids.contains(r.as_str()) {
                at_scenario(format!(
                    "expected incident '{label}': raw_refs {r} does not resolve to {}",
                    files.raw.describe("raw")
                ));
            }
            let event = ids::event_id_from_log(r);
            if files.events.present && !event_ids.contains(event.as_str()) {
                at_scenario(format!(
                    "expected incident '{label}': raw_refs {r} has no event in {} normalised \
                     from it ({event})",
                    files.events.rel
                ));
            }
            expected_events.push(event);
        }
        for r in expected.entity_refs.iter().flatten() {
            if !entity_ids.contains(r.as_str()) {
                at_scenario(format!(
                    "expected incident '{label}': entity_refs {r} does not resolve to {}",
                    files.entities.describe("entities")
                ));
            }
        }
        let mut reported = HashSet::new();
        for e in &expected_events {
            if benign.contains(e) && reported.insert(e) {
                at_scenario(format!(
                    "event {e} is both expected in '{label}' and denoted by benign_refs"
                ));
            }
        }
    }
}
