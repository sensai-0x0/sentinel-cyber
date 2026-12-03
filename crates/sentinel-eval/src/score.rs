//! `sentinel-eval score`: predicted incidents against scenario ground truth.
//!
//! Only forwarded predictions (severity high or critical) count. Each expected incident is
//! matched to the forwarded prediction sharing the most member events with it (ties: higher
//! severity, then the lexicographically smallest ID). It is *detected* if that match exists
//! and its severity is at least `min_severity`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use sentinel_core::udm::{
    Event, ExpectedIncident, Incident, IntegrityViolation, Scenario, check_wire, ids,
};
use sentinel_core::{Severity, UDM_VERSION};

use crate::load::{self, Format, read_lines};
use crate::{EvalError, UdmSchema};

/// Version of the JSON report format.
pub const REPORT_VERSION: &str = "1";

/// A scenario and the events needed to resolve `log_refs`.
#[derive(Debug, Clone)]
pub struct LoadedScenario {
    pub dir: PathBuf,
    pub scenario: Scenario,
    /// The scenario's events, when it lists an events file.
    pub events: Option<Vec<Event>>,
}

/// Load every scenario under `root` (each directory holding a `scenario.json`), sorted by path.
pub fn load_scenarios(root: &Path) -> Result<Vec<LoadedScenario>, EvalError> {
    let mut files = Vec::new();
    load::walk(root, &mut files)?;
    let mut out = Vec::new();
    for manifest in files
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "scenario.json"))
    {
        let dir = manifest.parent().unwrap_or(Path::new(".")).to_path_buf();
        let text = fs::read_to_string(manifest).map_err(|e| EvalError::io(manifest, e))?;
        let scenario: Scenario = serde_json::from_str(&text)
            .map_err(|e| EvalError::input(manifest, 1, format!("not a Scenario: {e}")))?;
        let events = match &scenario.files.events {
            Some(rel) if !load::is_contained(rel) => {
                return Err(EvalError::input(
                    manifest,
                    1,
                    format!("files.events {rel} must stay inside the scenario directory"),
                ));
            }
            Some(rel) => Some(load::read_typed::<Event>(&dir.join(rel))?),
            None => None,
        };
        out.push(LoadedScenario {
            dir,
            scenario,
            events,
        });
    }
    if out.is_empty() {
        return Err(EvalError::input(root, 0, "no scenario.json found"));
    }
    Ok(out)
}

/// Load predicted incidents: NDJSON, or a `.json` file holding one incident or an array.
/// Each must be schema-valid; IDs must be unique.
pub fn load_predictions(path: &Path, schema: &UdmSchema) -> Result<Vec<Incident>, EvalError> {
    let format = Format::of(path).unwrap_or(Format::Ndjson);
    let mut values: Vec<(usize, Value)> = Vec::new();
    for line in read_lines(path, format)? {
        match line.value {
            Ok(Value::Array(items)) if format == Format::Json => {
                values.extend(items.into_iter().map(|v| (line.line, v)));
            }
            Ok(value) => values.push((line.line, value)),
            Err(message) => return Err(EvalError::input(path, line.line, message)),
        }
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (line, value) in values {
        let errors = schema.errors("Incident", &value);
        if !errors.is_empty() {
            return Err(EvalError::input(
                path,
                line,
                format!("prediction is not a valid Incident: {}", errors.join("; ")),
            ));
        }
        let incident: Incident = serde_json::from_value(value)
            .map_err(|e| EvalError::input(path, line, format!("prediction rejected: {e}")))?;
        if !seen.insert(incident.id.clone()) {
            return Err(EvalError::input(
                path,
                line,
                format!("duplicate prediction id {}", incident.id),
            ));
        }
        out.push(incident);
    }
    Ok(out)
}

/// The figures a baseline report contributes to the regression gate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Baseline {
    pub high_precision: Option<f64>,
}

impl Baseline {
    /// Read a previous `--json` report (`report_version` "1").
    pub fn load(path: &Path) -> Result<Self, EvalError> {
        let text = fs::read_to_string(path).map_err(|e| EvalError::io(path, e))?;
        Self::from_json(&text).map_err(|message| EvalError::Baseline {
            path: path.to_path_buf(),
            message,
        })
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let version = value.get("report_version").and_then(Value::as_str);
        if version != Some(REPORT_VERSION) {
            return Err(format!("expected report_version \"{REPORT_VERSION}\""));
        }
        let high = value
            .pointer("/metrics/precision/high/value")
            .ok_or("missing metrics.precision.high.value")?;
        match high {
            Value::Null => Ok(Self {
                high_precision: None,
            }),
            other => other
                .as_f64()
                .map(|v| Self {
                    high_precision: Some(v),
                })
                .ok_or_else(|| "metrics.precision.high.value is not a number".to_owned()),
        }
    }
}

// ---- report -----------------------------------------------------------------------------

/// The full score report (`--json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub report_version: String,
    pub udm_version: String,
    pub inputs: Inputs,
    pub metrics: Metrics,
    pub expected: Vec<ExpectedResult>,
    pub predictions: Vec<PredictionResult>,
    pub benign_leakage: Vec<Leak>,
    pub integrity_violations: Vec<PredictionViolation>,
    pub gates: Vec<Gate>,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inputs {
    pub scenarios: usize,
    pub expected_incidents: usize,
    pub predictions: usize,
    pub forwarded_predictions: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    /// By expected severity (`min_severity`).
    pub recall: BySeverity<Recall>,
    /// By predicted severity.
    pub precision: BySeverity<Precision>,
    pub f1: BySeverity<Option<f64>>,
    pub overall: Overall,
    /// By ATT&CK technique, over every expected incident that lists it.
    pub techniques: BTreeMap<String, TechniqueRecall>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BySeverity<T> {
    pub critical: T,
    pub high: T,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recall {
    pub expected: usize,
    pub detected: usize,
    /// `null` when nothing was expected at this severity.
    pub value: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Precision {
    pub forwarded: usize,
    pub true_positives: usize,
    /// `null` when nothing was predicted at this severity.
    pub value: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Overall {
    pub recall: Option<f64>,
    pub precision: Option<f64>,
    pub f1: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TechniqueRecall {
    pub expected: usize,
    pub recalled: usize,
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpectedResult {
    pub scenario: String,
    pub label: String,
    pub min_severity: Severity,
    pub matched: Option<Match>,
    pub detected: bool,
    /// Present for detected incidents.
    pub completeness: Option<Completeness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    pub prediction: String,
    pub severity: Severity,
    /// Expected events that are members of the prediction.
    pub overlap: usize,
    pub expected_events: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Completeness {
    pub events: Coverage,
    pub entities: Coverage,
    pub techniques: Coverage,
    /// `null` when the expected incident is not `ordered`.
    pub order_ok: Option<bool>,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Coverage {
    pub covered: usize,
    pub expected: usize,
    /// `covered / expected`, 1.0 when nothing is expected.
    pub value: f64,
    pub missing: Vec<String>,
}

impl Coverage {
    fn full(&self) -> bool {
        self.covered == self.expected
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredictionResult {
    pub id: String,
    pub severity: Severity,
    pub forwarded: bool,
    /// Forwarded and the match for at least one expected incident.
    pub true_positive: bool,
    /// `scenario/label` of each expected incident this prediction is the match for.
    pub matches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leak {
    pub scenario: String,
    pub event: String,
    pub prediction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredictionViolation {
    pub prediction: String,
    #[serde(flatten)]
    pub violation: IntegrityViolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gate {
    pub name: String,
    pub passed: bool,
    /// What failed, naming scenario/label and IDs.
    pub failures: Vec<String>,
}

pub const GATE_CRITICAL_RECALL: &str = "critical_recall";
pub const GATE_COMPLETENESS: &str = "completeness";
pub const GATE_INTEGRITY: &str = "integrity";
pub const GATE_BENIGN_LEAKAGE: &str = "benign_leakage";
pub const GATE_HIGH_PRECISION: &str = "high_precision_no_regression";

impl Report {
    #[must_use]
    pub fn gate(&self, name: &str) -> Option<&Gate> {
        self.gates.iter().find(|g| g.name == name)
    }
}

// ---- scoring ------------------------------------------------------------------------------

// Counts are far below 2^52, so the conversion is exact.
#[allow(clippy::cast_precision_loss)]
fn ratio(n: usize, d: usize) -> Option<f64> {
    (d > 0).then(|| n as f64 / d as f64)
}

fn f1(precision: Option<f64>, recall: Option<f64>) -> Option<f64> {
    let (p, r) = (precision?, recall?);
    Some(if p + r > 0.0 {
        2.0 * p * r / (p + r)
    } else {
        0.0
    })
}

fn coverage<'a>(expected: impl IntoIterator<Item = &'a str>, present: &HashSet<&str>) -> Coverage {
    let mut seen = HashSet::new();
    let expected: Vec<&str> = expected.into_iter().filter(|e| seen.insert(*e)).collect();
    let missing: Vec<String> = expected
        .iter()
        .filter(|e| !present.contains(*e))
        .map(|e| (*e).to_owned())
        .collect();
    let covered = expected.len() - missing.len();
    Coverage {
        covered,
        expected: expected.len(),
        value: ratio(covered, expected.len()).unwrap_or(1.0),
        missing,
    }
}

/// Whether `expected` is a subsequence of `chain`.
fn in_order(expected: &[&str], chain: &[&str]) -> bool {
    let mut chain = chain.iter();
    expected.iter().all(|e| chain.any(|c| c == e))
}

/// Ground truth for one expected incident, with `log_refs` resolved to events.
struct Truth<'a> {
    scenario: &'a str,
    expected: &'a ExpectedIncident,
    events: Vec<String>,
}

impl Truth<'_> {
    fn name(&self) -> String {
        format!("{}/{}", self.scenario, self.expected.label)
    }
}

fn resolve(scenarios: &[LoadedScenario]) -> Result<Vec<Truth<'_>>, EvalError> {
    let mut out = Vec::new();
    for s in scenarios {
        let mut by_log: HashMap<&str, Vec<&str>> = HashMap::new();
        for event in s.events.iter().flatten() {
            if let Some(log) = &event.source_log {
                by_log
                    .entry(log.as_str())
                    .or_default()
                    .push(event.id.as_str());
            }
        }
        for expected in &s.scenario.expected_incidents {
            let mut events: Vec<String> = expected
                .event_refs
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect();
            for log in expected.log_refs.iter().flatten() {
                if s.events.is_some() {
                    let resolved = by_log.get(log.as_str()).ok_or_else(|| {
                        EvalError::input(
                            s.dir.join("scenario.json"),
                            1,
                            format!(
                                "expected incident '{}': log_refs {log} has no event with that source_log",
                                expected.label
                            ),
                        )
                    })?;
                    events.extend(resolved.iter().map(|e| (*e).to_owned()));
                } else {
                    // No events file: event IDs are deterministic from the log ID (ADR 0003).
                    events.push(ids::event_id_from_log(log).to_string());
                }
            }
            let mut seen = HashSet::new();
            events.retain(|e| seen.insert(e.clone()));
            out.push(Truth {
                scenario: &s.scenario.name,
                expected,
                events,
            });
        }
    }
    Ok(out)
}

/// Score `predictions` against `scenarios`. Pure: same inputs, same report.
#[allow(clippy::too_many_lines)] // one pass per metric, in report order
pub fn score(
    scenarios: &[LoadedScenario],
    predictions: &[Incident],
    baseline: Option<&Baseline>,
) -> Result<Report, EvalError> {
    let truths = resolve(scenarios)?;
    let forwarded: Vec<&Incident> = predictions.iter().filter(|p| p.is_forwarded()).collect();
    let members: HashMap<&str, HashSet<&str>> = forwarded
        .iter()
        .map(|p| {
            (
                p.id.as_str(),
                p.events.iter().map(|e| e.id.as_str()).collect(),
            )
        })
        .collect();
    let empty = HashSet::new();
    let members_of = |p: &Incident| members.get(p.id.as_str()).unwrap_or(&empty);

    // Match each expected incident.
    let mut matched_by: HashMap<&str, Vec<String>> = HashMap::new();
    let mut expected_results = Vec::new();
    let mut technique_counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut gate_recall = Vec::new();
    let mut gate_complete = Vec::new();
    for truth in &truths {
        let best = forwarded
            .iter()
            .map(|p| {
                let m = members_of(p);
                (
                    truth
                        .events
                        .iter()
                        .filter(|e| m.contains(e.as_str()))
                        .count(),
                    *p,
                )
            })
            .filter(|(overlap, _)| *overlap > 0)
            .max_by(|(oa, a), (ob, b)| {
                oa.cmp(ob)
                    .then(a.severity.cmp(&b.severity))
                    .then(b.id.cmp(&a.id))
            });
        let min_severity = Severity::from(truth.expected.min_severity);
        let detected = best.is_some_and(|(_, p)| p.severity >= min_severity);
        let chain: Vec<&str> = best
            .map(|(_, p)| p.techniques.iter().map(|s| s.technique.as_str()).collect())
            .unwrap_or_default();
        for technique in &truth.expected.techniques {
            let entry = technique_counts.entry(technique.to_string()).or_default();
            entry.0 += 1;
            if detected && chain.contains(&technique.as_str()) {
                entry.1 += 1;
            }
        }
        if let Some((_, p)) = best {
            matched_by
                .entry(p.id.as_str())
                .or_default()
                .push(truth.name());
        }
        let completeness = best.filter(|_| detected).map(|(_, p)| {
            let entities: HashSet<&str> = p.entities.iter().map(|e| e.id.as_str()).collect();
            let chain_set: HashSet<&str> = chain.iter().copied().collect();
            let expected_techniques: Vec<&str> = truth
                .expected
                .techniques
                .iter()
                .map(sentinel_core::udm::TechniqueId::as_str)
                .collect();
            let events = coverage(truth.events.iter().map(String::as_str), members_of(p));
            let entities = coverage(
                truth
                    .expected
                    .entity_refs
                    .iter()
                    .flatten()
                    .map(sentinel_core::udm::EntityId::as_str),
                &entities,
            );
            let techniques = coverage(expected_techniques.iter().copied(), &chain_set);
            let order_ok = truth
                .expected
                .is_ordered()
                .then(|| in_order(&expected_techniques, &chain));
            let complete =
                events.full() && entities.full() && techniques.full() && order_ok != Some(false);
            Completeness {
                events,
                entities,
                techniques,
                order_ok,
                complete,
            }
        });
        match (best, detected) {
            (_, true) => {}
            (None, false) => gate_recall.push((
                min_severity,
                format!(
                    "{}: not detected (no forwarded prediction contains any of its {} events)",
                    truth.name(),
                    truth.events.len()
                ),
            )),
            (Some((_, p)), false) => gate_recall.push((
                min_severity,
                format!(
                    "{}: not detected (best match {} is {}, needs {})",
                    truth.name(),
                    p.id,
                    severity_name(p.severity),
                    severity_name(min_severity)
                ),
            )),
        }
        if let (Some((_, p)), Some(c)) = (best, &completeness) {
            if !c.complete {
                gate_complete.push(incomplete_message(truth, p, c, &chain));
            }
        }
        expected_results.push(ExpectedResult {
            scenario: truth.scenario.to_owned(),
            label: truth.expected.label.clone(),
            min_severity,
            matched: best.map(|(overlap, p)| Match {
                prediction: p.id.to_string(),
                severity: p.severity,
                overlap,
                expected_events: truth.events.len(),
            }),
            detected,
            completeness,
        });
    }

    // Recall by expected severity; precision by predicted severity.
    let recall_at = |severity: Severity| {
        let at: Vec<&ExpectedResult> = expected_results
            .iter()
            .filter(|r| r.min_severity == severity)
            .collect();
        let detected = at.iter().filter(|r| r.detected).count();
        Recall {
            expected: at.len(),
            detected,
            value: ratio(detected, at.len()),
        }
    };
    let prediction_results: Vec<PredictionResult> = predictions
        .iter()
        .map(|p| {
            let matches = if p.is_forwarded() {
                matched_by.get(p.id.as_str()).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            PredictionResult {
                id: p.id.to_string(),
                severity: p.severity,
                forwarded: p.is_forwarded(),
                true_positive: !matches.is_empty(),
                matches,
            }
        })
        .collect();
    let precision_at = |severity: Severity| {
        let at: Vec<&PredictionResult> = prediction_results
            .iter()
            .filter(|p| p.forwarded && p.severity == severity)
            .collect();
        let tp = at.iter().filter(|p| p.true_positive).count();
        Precision {
            forwarded: at.len(),
            true_positives: tp,
            value: ratio(tp, at.len()),
        }
    };
    let recall = BySeverity {
        critical: recall_at(Severity::Critical),
        high: recall_at(Severity::High),
    };
    let precision = BySeverity {
        critical: precision_at(Severity::Critical),
        high: precision_at(Severity::High),
    };
    let f1s = BySeverity {
        critical: f1(precision.critical.value, recall.critical.value),
        high: f1(precision.high.value, recall.high.value),
    };
    let detected_total = expected_results.iter().filter(|r| r.detected).count();
    let tp_total = prediction_results
        .iter()
        .filter(|p| p.true_positive)
        .count();
    let overall_recall = ratio(detected_total, expected_results.len());
    let overall_precision = ratio(tp_total, forwarded.len());
    let techniques = technique_counts
        .into_iter()
        .map(|(t, (expected, recalled))| {
            (
                t,
                TechniqueRecall {
                    expected,
                    recalled,
                    value: ratio(recalled, expected).unwrap_or(1.0),
                },
            )
        })
        .collect();

    // Benign leakage and integrity, over forwarded predictions only.
    let mut benign_leakage = Vec::new();
    for s in scenarios {
        for benign in &s.scenario.benign_event_refs {
            for p in &forwarded {
                if members_of(p).contains(benign.as_str()) {
                    benign_leakage.push(Leak {
                        scenario: s.scenario.name.clone(),
                        event: benign.to_string(),
                        prediction: p.id.to_string(),
                    });
                }
            }
        }
    }
    let integrity_violations: Vec<PredictionViolation> = forwarded
        .iter()
        .flat_map(|p| {
            check_wire(p)
                .into_iter()
                .map(|violation| PredictionViolation {
                    prediction: p.id.to_string(),
                    violation,
                })
        })
        .collect();

    // Gates.
    let mut gates = vec![
        gate(
            GATE_CRITICAL_RECALL,
            gate_recall
                .into_iter()
                .filter(|(s, _)| *s == Severity::Critical)
                .map(|(_, m)| m)
                .collect(),
        ),
        gate(GATE_COMPLETENESS, gate_complete),
        gate(
            GATE_INTEGRITY,
            integrity_violations
                .iter()
                .map(|v| format!("{}: {}", v.prediction, v.violation.as_reason()))
                .collect(),
        ),
        gate(
            GATE_BENIGN_LEAKAGE,
            benign_leakage
                .iter()
                .map(|l| {
                    format!(
                        "{}: benign event {} is a member of forwarded {}",
                        l.scenario, l.event, l.prediction
                    )
                })
                .collect(),
        ),
    ];
    if let Some(baseline) = baseline {
        // No high predictions now means no high false positives: not a regression.
        let failures = match (precision.high.value, baseline.high_precision) {
            (Some(now), Some(before)) if now < before => vec![format!(
                "high precision {now:.3} ({}/{}) < baseline {before:.3}; false positives: {}",
                precision.high.true_positives,
                precision.high.forwarded,
                prediction_results
                    .iter()
                    .filter(|p| p.forwarded && p.severity == Severity::High && !p.true_positive)
                    .map(|p| p.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )],
            _ => Vec::new(),
        };
        gates.push(gate(GATE_HIGH_PRECISION, failures));
    }
    let passed = gates.iter().all(|g| g.passed);

    Ok(Report {
        report_version: REPORT_VERSION.to_owned(),
        udm_version: UDM_VERSION.to_owned(),
        inputs: Inputs {
            scenarios: scenarios.len(),
            expected_incidents: expected_results.len(),
            predictions: predictions.len(),
            forwarded_predictions: forwarded.len(),
        },
        metrics: Metrics {
            recall,
            precision,
            f1: f1s,
            overall: Overall {
                recall: overall_recall,
                precision: overall_precision,
                f1: f1(overall_precision, overall_recall),
            },
            techniques,
        },
        expected: expected_results,
        predictions: prediction_results,
        benign_leakage,
        integrity_violations,
        gates,
        passed,
    })
}

fn gate(name: &str, failures: Vec<String>) -> Gate {
    Gate {
        name: name.to_owned(),
        passed: failures.is_empty(),
        failures,
    }
}

fn incomplete_message(truth: &Truth<'_>, p: &Incident, c: &Completeness, chain: &[&str]) -> String {
    let mut parts = Vec::new();
    for (what, cov) in [
        ("events", &c.events),
        ("entities", &c.entities),
        ("techniques", &c.techniques),
    ] {
        if !cov.full() {
            parts.push(format!(
                "{what} {}/{} (missing {})",
                cov.covered,
                cov.expected,
                cov.missing.join(", ")
            ));
        }
    }
    if c.order_ok == Some(false) {
        let expected: Vec<&str> = truth
            .expected
            .techniques
            .iter()
            .map(sentinel_core::udm::TechniqueId::as_str)
            .collect();
        parts.push(format!(
            "chain order {} does not contain {} in order",
            chain.join(" > "),
            expected.join(" > ")
        ));
    }
    format!(
        "{}: {} incomplete: {}",
        truth.name(),
        p.id,
        parts.join("; ")
    )
}

pub(crate) fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Informational => "informational",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsequence_order() {
        assert!(in_order(&["a", "c"], &["a", "b", "c"]));
        assert!(!in_order(&["c", "a"], &["a", "b", "c"]));
        assert!(!in_order(&["a", "d"], &["a", "b", "c"]));
        assert!(in_order(&[], &["a"]));
    }

    #[test]
    fn f1_edges() {
        assert_eq!(f1(None, Some(1.0)), None);
        assert_eq!(f1(Some(0.0), Some(0.0)), Some(0.0));
        assert_eq!(f1(Some(1.0), Some(1.0)), Some(1.0));
    }

    #[test]
    fn baseline_parsing() {
        let b = Baseline::from_json(
            r#"{"report_version":"1","metrics":{"precision":{"high":{"value":0.5}}}}"#,
        )
        .unwrap();
        assert_eq!(b.high_precision, Some(0.5));
        let none = Baseline::from_json(
            r#"{"report_version":"1","metrics":{"precision":{"high":{"value":null}}}}"#,
        )
        .unwrap();
        assert_eq!(none.high_precision, None);
        assert!(Baseline::from_json(r#"{"report_version":"2"}"#).is_err());
    }
}
