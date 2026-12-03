//! `sentinel-eval validate`: schema, integrity and scenario referential checks.
//!
//! Each object's type is inferred from its `id` prefix. Schema-valid objects are also
//! parsed into the Rust UDM types (a disagreement means the mirror drifted from the schema),
//! and incidents go through [`check_integrity`]. A directory holding a `scenario.json` whose
//! `name` matches the directory is a scenario directory and gets cross-file checks.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use sentinel_core::udm::{EventId, IdKind, Scenario, check_integrity, ids};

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
            check_scenario(located, scenario, &objects, &by_file, &mut report);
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
        .any(|l| l.value.as_ref().is_ok_and(|v| kind_of(v).is_some()));
    let any_broken = lines.iter().any(|l| l.value.is_err());
    if !any_udm && !any_broken {
        report.skipped += 1;
        report.notes.push(format!(
            "{}: skipped (not UDM: no object has an `id` with a known prefix)",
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
        let Some(kind) = kind_of(&value) else {
            report.problems.push(problem(
                path,
                l.line,
                id.as_deref(),
                "not a UDM object (no `id` with a known prefix)",
            ));
            continue;
        };
        report.objects += 1;
        let errors = schema.errors(kind.object_type(), &value);
        if !errors.is_empty() {
            for error in errors {
                report.problems.push(problem(
                    path,
                    l.line,
                    id.as_deref(),
                    format!("schema {}: {error}", kind.object_type()),
                ));
            }
            continue;
        }
        match Obj::parse(kind, value) {
            Err(e) => report.problems.push(problem(
                path,
                l.line,
                id.as_deref(),
                format!(
                    "schema-valid {} rejected by the Rust UDM types (mirror drift): {e}",
                    kind.object_type()
                ),
            )),
            Ok(obj) => {
                if let Obj::Incident(incident) = &obj {
                    for v in check_integrity(incident) {
                        report
                            .problems
                            .push(problem(path, l.line, id.as_deref(), v.as_reason()));
                    }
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

#[allow(clippy::too_many_lines)] // one linear pass over the scenario's cross-file rules
fn check_scenario(
    at: &Located,
    scenario: &Scenario,
    objects: &[Located],
    by_file: &HashMap<&Path, Vec<&Located>>,
    report: &mut ValidateReport,
) {
    let sid = Some(scenario.id.as_str());
    let dir = at.path.parent().unwrap_or(Path::new("."));
    let canon_dir = at.canon.parent().unwrap_or(Path::new("."));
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
    let at_scenario = |message: String| problem(&at.path, at.line, sid, message);

    let files = &scenario.files;
    let mut listed: HashMap<&str, Listed<'_>> = HashMap::new();
    for (key, rel, expected) in [
        ("logs", &files.logs, IdKind::Log),
        ("events", &files.events, IdKind::Event),
        ("entities", &files.entities, IdKind::Entity),
        ("indicators", &files.indicators, IdKind::Indicator),
    ] {
        let mut entry = Listed::default();
        if let Some(rel) = rel {
            entry.rel.clone_from(rel);
            entry.present = true;
            if !load::is_contained(rel) {
                problems.push(at_scenario(format!(
                    "files.{key}: {rel} must be a relative path inside the scenario directory"
                )));
            } else if let Ok(canon) = fs::canonicalize(dir.join(rel)) {
                if Format::of(&canon).is_none() {
                    problems.push(at_scenario(format!(
                        "files.{key}: {rel} is not a .json or .ndjson file"
                    )));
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
                                expected.object_type(),
                                o.obj.kind().object_type()
                            ),
                        ));
                    }
                }
            } else {
                problems.push(at_scenario(format!("files.{key}: {rel} does not exist")));
            }
        }
        listed.insert(key, entry);
    }
    let get = |key: &str| listed.get(key);
    let (Some(logs), Some(events), Some(entities), Some(indicators)) = (
        get("logs"),
        get("events"),
        get("entities"),
        get("indicators"),
    ) else {
        return;
    };

    // No duplicate IDs across the scenario and its files.
    let mut first: HashMap<&str, &Located> = HashMap::new();
    first.insert(scenario.id.as_str(), at);
    for o in [logs, events, entities, indicators]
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

    let log_ids = logs.ids();
    let event_ids = events.ids();
    let entity_ids = entities.ids();
    let indicator_ids = indicators.ids();

    // Event links and lineage resolve inside the scenario.
    let mut events_by_log: HashMap<&str, Vec<&EventId>> = HashMap::new();
    for o in &events.objects {
        let Obj::Event(event) = &o.obj else { continue };
        let mut reported = HashSet::new();
        for link in &event.entities {
            let r = link.entity.as_str();
            if !entity_ids.contains(r) && reported.insert(r) {
                problems.push(problem(
                    &o.path,
                    o.line,
                    Some(event.id.as_str()),
                    format!(
                        "entity {r} does not resolve to {}",
                        entities.describe("entities")
                    ),
                ));
            }
        }
        if let Some(log) = &event.source_log {
            events_by_log
                .entry(log.as_str())
                .or_default()
                .push(&event.id);
            if logs.present && !log_ids.contains(log.as_str()) {
                problems.push(problem(
                    &o.path,
                    o.line,
                    Some(event.id.as_str()),
                    format!("source_log {log} does not resolve to {}", logs.rel),
                ));
            }
        }
    }

    // Ground truth resolves, and expected and benign events do not overlap.
    let benign: HashSet<&str> = scenario
        .benign_event_refs
        .iter()
        .map(EventId::as_str)
        .collect();
    for r in &scenario.benign_event_refs {
        if !event_ids.contains(r.as_str()) {
            problems.push(at_scenario(format!(
                "benign_event_refs {r} does not resolve to {}",
                events.describe("events")
            )));
        }
    }
    for expected in &scenario.expected_incidents {
        let label = &expected.label;
        let mut expected_events: Vec<String> = Vec::new();
        for r in expected.event_refs.iter().flatten() {
            expected_events.push(r.to_string());
            if !event_ids.contains(r.as_str()) {
                problems.push(at_scenario(format!(
                    "expected incident '{label}': event_refs {r} does not resolve to {}",
                    events.describe("events")
                )));
            }
        }
        for r in expected.log_refs.iter().flatten() {
            if !log_ids.contains(r.as_str()) {
                problems.push(at_scenario(format!(
                    "expected incident '{label}': log_refs {r} does not resolve to {}",
                    logs.describe("logs")
                )));
            }
            if events.present {
                match events_by_log.get(r.as_str()) {
                    Some(evts) => expected_events.extend(evts.iter().map(ToString::to_string)),
                    None => problems.push(at_scenario(format!(
                        "expected incident '{label}': log_refs {r} has no event in {} with that source_log",
                        events.rel
                    ))),
                }
            } else {
                expected_events.push(ids::event_id_from_log(r).to_string());
            }
        }
        for r in expected.entity_refs.iter().flatten() {
            if !entity_ids.contains(r.as_str()) {
                problems.push(at_scenario(format!(
                    "expected incident '{label}': entity_refs {r} does not resolve to {}",
                    entities.describe("entities")
                )));
            }
        }
        let mut reported = HashSet::new();
        for e in &expected_events {
            if benign.contains(e.as_str()) && reported.insert(e.clone()) {
                problems.push(at_scenario(format!(
                    "event {e} is both expected in '{label}' and listed in benign_event_refs"
                )));
            }
        }
    }

    // Incidents stored in the scenario directory: finding and indicator refs resolve.
    let dir_findings: HashSet<&str> = objects
        .iter()
        .filter(|o| o.canon.starts_with(canon_dir))
        .filter(|o| matches!(o.obj, Obj::Finding(_)))
        .map(|o| o.obj.id())
        .collect();
    for o in objects.iter().filter(|o| o.canon.starts_with(canon_dir)) {
        let Obj::Incident(incident) = &o.obj else {
            continue;
        };
        let findings: HashSet<&str> = incident
            .findings
            .iter()
            .map(|f| f.id.as_str())
            .chain(dir_findings.iter().copied())
            .collect();
        let intel: HashSet<&str> = incident
            .indicators
            .iter()
            .map(|i| i.id.as_str())
            .chain(indicator_ids.iter().copied())
            .collect();
        let finding_refs = incident
            .techniques
            .iter()
            .flat_map(|s| {
                s.finding_refs
                    .iter()
                    .map(sentinel_core::udm::FindingId::as_str)
            })
            .chain(
                incident
                    .analysis
                    .iter()
                    .flatten()
                    .flat_map(|a| a.claims.iter())
                    .flat_map(|c| {
                        c.evidence_refs
                            .iter()
                            .map(sentinel_core::udm::EvidenceRef::as_str)
                    })
                    .filter(|r| IdKind::of(r) == Some(IdKind::Finding)),
            );
        let intel_refs = incident.findings.iter().flat_map(|f| {
            f.intel_refs
                .iter()
                .flatten()
                .map(sentinel_core::udm::IndicatorId::as_str)
        });
        let mut reported = HashSet::new();
        for (r, pool, what) in finding_refs
            .map(|r| (r, &findings, "finding"))
            .chain(intel_refs.map(|r| (r, &intel, "indicator")))
        {
            if !pool.contains(r) && reported.insert(r) {
                problems.push(problem(
                    &o.path,
                    o.line,
                    Some(incident.id.as_str()),
                    format!("{what} {r} does not resolve in the incident or the scenario"),
                ));
            }
        }
    }

    report.problems.extend(problems);
}
