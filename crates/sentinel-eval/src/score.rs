//! `sentinel-eval score`: predicted incidents against scenario ground truth.
//!
//! Predictions are [`IncidentBundle`]s, bare or inside an [`IncidentMessage`]. Only forwarded
//! predictions (`severity_id` 4 High or 5 Critical) count. Each expected incident is matched to
//! the forwarded prediction sharing the most member events with it (ties: higher severity, then
//! the lexicographically smallest ID). It is *detected* if that match exists and its severity is
//! at least `min_severity_id`. `raw_refs` and raw `benign_refs` denote the events normalised
//! from them, by deterministic ID ([`ids::event_id_from_log`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use sentinel_core::UDM_VERSION;
use sentinel_core::udm::{
    ExpectedIncident, IncidentBundle, IncidentMessage, IntegrityViolation, KindError, ObjectKind,
    Scenario, SeverityId, TechniqueId, check_wire, ids,
};

use crate::load::{self, Format, read_lines};
use crate::{EvalError, UdmSchema};

/// Version of the JSON report format. "2": severities are OCSF `severity_id`s.
pub const REPORT_VERSION: &str = "2";

/// Report versions accepted as a `--baseline` (the high-precision figure is unchanged).
pub const BASELINE_REPORT_VERSIONS: [&str; 2] = ["1", "2"];

/// A scenario's ground truth.
#[derive(Debug, Clone)]
pub struct LoadedScenario {
    pub dir: PathBuf,
    pub scenario: Scenario,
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
        out.push(LoadedScenario { dir, scenario });
    }
    if out.is_empty() {
        return Err(EvalError::input(root, 0, "no scenario.json found"));
    }
    Ok(out)
}

/// Load predicted incidents: NDJSON, or a `.json` file holding one prediction or an array.
/// Each is a schema-valid `IncidentBundle` or `IncidentMessage` (whose `data` is the bundle);
/// bundle IDs must be unique.
pub fn load_predictions(path: &Path, schema: &UdmSchema) -> Result<Vec<IncidentBundle>, EvalError> {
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
        let bundle = prediction(path, line, value, schema)?;
        if !seen.insert(bundle.id.clone()) {
            return Err(EvalError::input(
                path,
                line,
                format!("duplicate prediction id {}", bundle.id),
            ));
        }
        out.push(bundle);
    }
    Ok(out)
}

fn prediction(
    path: &Path,
    line: usize,
    value: Value,
    schema: &UdmSchema,
) -> Result<IncidentBundle, EvalError> {
    let kind = ObjectKind::of(&value);
    let def = match kind {
        Ok(kind @ (ObjectKind::IncidentBundle | ObjectKind::IncidentMessage)) => kind.schema_def(),
        Err(KindError::UnknownEnvelopeType) => {
            return Err(EvalError::input(
                path,
                line,
                "prediction has an unknown envelope type (neither a raw record nor an incident message)",
            ));
        }
        _ => {
            return Err(EvalError::input(
                path,
                line,
                "prediction is neither an IncidentBundle nor an IncidentMessage",
            ));
        }
    };
    let errors = schema.errors(def, &value);
    if !errors.is_empty() {
        return Err(EvalError::input(
            path,
            line,
            format!("prediction is not a valid {def}: {}", errors.join("; ")),
        ));
    }
    let rejected =
        |e: serde_json::Error| EvalError::input(path, line, format!("prediction rejected: {e}"));
    if kind == Ok(ObjectKind::IncidentMessage) {
        let message: IncidentMessage = serde_json::from_value(value).map_err(rejected)?;
        if message.id != message.data.id {
            return Err(EvalError::input(
                path,
                line,
                format!(
                    "IncidentMessage id {} is not its bundle id {}",
                    message.id, message.data.id
                ),
            ));
        }
        Ok(*message.data)
    } else {
        serde_json::from_value(value).map_err(rejected)
    }
}

/// The figures a baseline report contributes to the regression gate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Baseline {
    pub high_precision: Option<f64>,
}

impl Baseline {
    /// Read a previous `--json` report (any of [`BASELINE_REPORT_VERSIONS`]).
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
        if !version.is_some_and(|v| BASELINE_REPORT_VERSIONS.contains(&v)) {
            return Err(format!(
                "expected report_version one of {}",
                BASELINE_REPORT_VERSIONS.join(", ")
            ));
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
    /// By expected severity (`min_severity_id`).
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
    pub min_severity_id: SeverityId,
    pub matched: Option<Match>,
    pub detected: bool,
    /// Present for detected incidents.
    pub completeness: Option<Completeness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    pub prediction: String,
    pub severity_id: SeverityId,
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
    pub severity_id: SeverityId,
    pub forwarded: bool,
    /// Forwarded and the match for at least one expected incident.
    pub true_positive: bool,
    /// `scenario/label` of each expected incident this prediction is the match for.
    pub matches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leak {
    pub scenario: String,
    /// The `benign_refs` entry (an event ID, or a raw record ID).
    pub reference: String,
    /// The event it denotes.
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

/// Ground truth for one expected incident, with `raw_refs` resolved to events.
struct Truth<'a> {
    scenario: &'a str,
    expected: &'a ExpectedIncident,
    min_severity_id: SeverityId,
    events: Vec<String>,
}

impl Truth<'_> {
    fn name(&self) -> String {
        format!("{}/{}", self.scenario, self.expected.label)
    }
}

fn resolve(scenarios: &[LoadedScenario]) -> Vec<Truth<'_>> {
    let mut out = Vec::new();
    for s in scenarios {
        for expected in &s.scenario.expected_incidents {
            let refs = expected.event_refs.iter().flatten().cloned();
            // Event IDs are deterministic from the raw record ID (ADR 0003).
            let raw = expected
                .raw_refs
                .iter()
                .flatten()
                .map(ids::event_id_from_log);
            let mut seen = HashSet::new();
            let events = refs
                .chain(raw)
                .map(|e| e.to_string())
                .filter(|e| seen.insert(e.clone()))
                .collect();
            out.push(Truth {
                scenario: &s.scenario.name,
                expected,
                min_severity_id: expected.min_severity_id.into(),
                events,
            });
        }
    }
    out
}

/// Whether `a` is at least as severe as `b`, by [`SeverityId::rank`].
fn at_least(a: SeverityId, b: SeverityId) -> bool {
    a.rank() >= b.rank()
}

/// Score `predictions` against `scenarios`. Pure: same inputs, same report.
#[must_use]
pub fn score(
    scenarios: &[LoadedScenario],
    predictions: &[IncidentBundle],
    baseline: Option<&Baseline>,
) -> Report {
    let truths = resolve(scenarios);
    let forwarded = forwarded_predictions(predictions);
    let matching = match_expected(&truths, &forwarded);
    let prediction_results = judge_predictions(predictions, &matching.matched_by);
    let metrics = metrics(
        &matching.expected,
        &prediction_results,
        forwarded.len(),
        matching.techniques,
    );
    let benign_leakage = benign_leakage(scenarios, &forwarded);
    let integrity_violations = integrity_violations(&forwarded);

    let mut gates = vec![
        gate(GATE_CRITICAL_RECALL, matching.critical_misses),
        gate(GATE_COMPLETENESS, matching.incomplete),
        gate(
            GATE_INTEGRITY,
            integrity_violations
                .iter()
                .map(|v| format!("{}: {}", v.prediction, v.violation.as_reason()))
                .collect(),
        ),
        gate(
            GATE_BENIGN_LEAKAGE,
            benign_leakage.iter().map(Leak::reason).collect(),
        ),
    ];
    if let Some(baseline) = baseline {
        gates.push(precision_gate(
            baseline,
            &metrics.precision.high,
            &prediction_results,
        ));
    }
    let passed = gates.iter().all(|g| g.passed);

    Report {
        report_version: REPORT_VERSION.to_owned(),
        udm_version: UDM_VERSION.to_owned(),
        inputs: Inputs {
            scenarios: scenarios.len(),
            expected_incidents: matching.expected.len(),
            predictions: predictions.len(),
            forwarded_predictions: forwarded.len(),
        },
        metrics,
        expected: matching.expected,
        predictions: prediction_results,
        benign_leakage,
        integrity_violations,
        gates,
        passed,
    }
}

/// A forwarded prediction with the IDs of its member events.
struct Forwarded<'a> {
    bundle: &'a IncidentBundle,
    members: HashSet<&'a str>,
}

fn forwarded_predictions(predictions: &[IncidentBundle]) -> Vec<Forwarded<'_>> {
    predictions
        .iter()
        .filter(|p| p.is_forwarded())
        .map(|bundle| Forwarded {
            bundle,
            members: bundle.events.iter().map(|e| e.uid().as_str()).collect(),
        })
        .collect()
}

/// The forwarded prediction sharing the most events with `truth`, and how many it shares.
/// Ties: higher severity, then the lexicographically smallest ID.
fn best_match<'f, 'a>(
    truth: &Truth<'_>,
    forwarded: &'f [Forwarded<'a>],
) -> Option<(usize, &'f Forwarded<'a>)> {
    forwarded
        .iter()
        .map(|f| {
            let overlap = truth
                .events
                .iter()
                .filter(|e| f.members.contains(e.as_str()))
                .count();
            (overlap, f)
        })
        .filter(|(overlap, _)| *overlap > 0)
        .max_by(|(oa, a), (ob, b)| {
            oa.cmp(ob)
                .then(
                    a.bundle
                        .severity_id()
                        .rank()
                        .cmp(&b.bundle.severity_id().rank()),
                )
                .then(b.bundle.id.cmp(&a.bundle.id))
        })
}

/// Every expected incident judged against the forwarded predictions.
#[derive(Default)]
struct Matching<'a> {
    expected: Vec<ExpectedResult>,
    /// Prediction ID → `scenario/label` of each expected incident it is the match for.
    matched_by: HashMap<&'a str, Vec<String>>,
    /// Technique → (expected, recalled).
    techniques: BTreeMap<String, (usize, usize)>,
    /// Why each undetected Critical incident was missed.
    critical_misses: Vec<String>,
    /// Why each detected incident is incomplete.
    incomplete: Vec<String>,
}

fn match_expected<'a>(truths: &[Truth<'_>], forwarded: &[Forwarded<'a>]) -> Matching<'a> {
    let mut out = Matching::default();
    for truth in truths {
        let best = best_match(truth, forwarded);
        let min_severity_id = truth.min_severity_id;
        let detected =
            best.is_some_and(|(_, f)| at_least(f.bundle.severity_id().ocsf(), min_severity_id));
        let chain: Vec<&str> = best
            .map(|(_, f)| {
                f.bundle
                    .chain
                    .iter()
                    .map(|s| s.technique.as_str())
                    .collect()
            })
            .unwrap_or_default();
        for technique in &truth.expected.techniques {
            let entry = out.techniques.entry(technique.to_string()).or_default();
            entry.0 += 1;
            if detected && chain.contains(&technique.as_str()) {
                entry.1 += 1;
            }
        }
        if let Some((_, f)) = best {
            out.matched_by
                .entry(f.bundle.id.as_str())
                .or_default()
                .push(truth.name());
        }
        let completeness = best
            .filter(|_| detected)
            .map(|(_, f)| completeness(truth, f.bundle, &f.members, &chain));
        if !detected && min_severity_id == SeverityId::Critical {
            out.critical_misses
                .push(not_detected_message(truth, best.map(|(_, f)| f.bundle)));
        }
        if let (Some((_, f)), Some(c)) = (best, &completeness)
            && !c.complete
        {
            out.incomplete
                .push(incomplete_message(truth, f.bundle, c, &chain));
        }
        out.expected.push(ExpectedResult {
            scenario: truth.scenario.to_owned(),
            label: truth.expected.label.clone(),
            min_severity_id,
            matched: best.map(|(overlap, f)| Match {
                prediction: f.bundle.id.to_string(),
                severity_id: f.bundle.severity_id().ocsf(),
                overlap,
                expected_events: truth.events.len(),
            }),
            detected,
            completeness,
        });
    }
    out
}

fn not_detected_message(truth: &Truth<'_>, best: Option<&IncidentBundle>) -> String {
    match best {
        None => format!(
            "{}: not detected (no forwarded prediction contains any of its {} events)",
            truth.name(),
            truth.events.len()
        ),
        Some(p) => format!(
            "{}: not detected (best match {} is severity_id {}, needs {})",
            truth.name(),
            p.id,
            p.severity_id(),
            truth.min_severity_id
        ),
    }
}

fn judge_predictions(
    predictions: &[IncidentBundle],
    matched_by: &HashMap<&str, Vec<String>>,
) -> Vec<PredictionResult> {
    predictions
        .iter()
        .map(|p| {
            let matches = if p.is_forwarded() {
                matched_by.get(p.id.as_str()).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            PredictionResult {
                id: p.id.to_string(),
                severity_id: p.severity_id().ocsf(),
                forwarded: p.is_forwarded(),
                true_positive: !matches.is_empty(),
                matches,
            }
        })
        .collect()
}

/// Recall by expected severity; precision by predicted severity.
fn metrics(
    expected: &[ExpectedResult],
    predictions: &[PredictionResult],
    forwarded: usize,
    technique_counts: BTreeMap<String, (usize, usize)>,
) -> Metrics {
    let recall = BySeverity {
        critical: recall_at(expected, SeverityId::Critical),
        high: recall_at(expected, SeverityId::High),
    };
    let precision = BySeverity {
        critical: precision_at(predictions, SeverityId::Critical),
        high: precision_at(predictions, SeverityId::High),
    };
    let f1s = BySeverity {
        critical: f1(precision.critical.value, recall.critical.value),
        high: f1(precision.high.value, recall.high.value),
    };
    let detected = expected.iter().filter(|r| r.detected).count();
    let true_positives = predictions.iter().filter(|p| p.true_positive).count();
    let overall_recall = ratio(detected, expected.len());
    let overall_precision = ratio(true_positives, forwarded);
    let techniques = technique_counts
        .into_iter()
        .map(|(t, (expected, recalled))| {
            let recall = TechniqueRecall {
                expected,
                recalled,
                value: ratio(recalled, expected).unwrap_or(1.0),
            };
            (t, recall)
        })
        .collect();
    Metrics {
        recall,
        precision,
        f1: f1s,
        overall: Overall {
            recall: overall_recall,
            precision: overall_precision,
            f1: f1(overall_precision, overall_recall),
        },
        techniques,
    }
}

fn recall_at(expected: &[ExpectedResult], severity: SeverityId) -> Recall {
    let at: Vec<&ExpectedResult> = expected
        .iter()
        .filter(|r| r.min_severity_id == severity)
        .collect();
    let detected = at.iter().filter(|r| r.detected).count();
    Recall {
        expected: at.len(),
        detected,
        value: ratio(detected, at.len()),
    }
}

fn precision_at(predictions: &[PredictionResult], severity: SeverityId) -> Precision {
    let at: Vec<&PredictionResult> = predictions
        .iter()
        .filter(|p| p.forwarded && p.severity_id == severity)
        .collect();
    let tp = at.iter().filter(|p| p.true_positive).count();
    Precision {
        forwarded: at.len(),
        true_positives: tp,
        value: ratio(tp, at.len()),
    }
}

/// Benign events that are members of a forwarded prediction.
fn benign_leakage(scenarios: &[LoadedScenario], forwarded: &[Forwarded<'_>]) -> Vec<Leak> {
    let mut out = Vec::new();
    for s in scenarios {
        for benign in &s.scenario.benign_refs {
            let event = benign.event_id();
            for f in forwarded {
                if f.members.contains(event.as_str()) {
                    out.push(Leak {
                        scenario: s.scenario.name.clone(),
                        reference: benign.to_string(),
                        event: event.to_string(),
                        prediction: f.bundle.id.to_string(),
                    });
                }
            }
        }
    }
    out
}

impl Leak {
    fn reason(&self) -> String {
        if self.reference == self.event {
            format!(
                "{}: benign event {} is a member of forwarded {}",
                self.scenario, self.event, self.prediction
            )
        } else {
            format!(
                "{}: benign event {} (from {}) is a member of forwarded {}",
                self.scenario, self.event, self.reference, self.prediction
            )
        }
    }
}

fn integrity_violations(forwarded: &[Forwarded<'_>]) -> Vec<PredictionViolation> {
    forwarded
        .iter()
        .flat_map(|f| {
            check_wire(f.bundle)
                .into_iter()
                .map(|violation| PredictionViolation {
                    prediction: f.bundle.id.to_string(),
                    violation,
                })
        })
        .collect()
}

/// High precision must not fall below the baseline's. No high predictions now means no high
/// false positives: not a regression.
fn precision_gate(baseline: &Baseline, high: &Precision, predictions: &[PredictionResult]) -> Gate {
    let failures = match (high.value, baseline.high_precision) {
        (Some(now), Some(before)) if now < before => vec![format!(
            "high precision {now:.3} ({}/{}) < baseline {before:.3}; false positives: {}",
            high.true_positives,
            high.forwarded,
            predictions
                .iter()
                .filter(|p| p.forwarded && p.severity_id == SeverityId::High && !p.true_positive)
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )],
        _ => Vec::new(),
    };
    gate(GATE_HIGH_PRECISION, failures)
}

fn completeness(
    truth: &Truth<'_>,
    p: &IncidentBundle,
    members: &HashSet<&str>,
    chain: &[&str],
) -> Completeness {
    let entities: HashSet<&str> = p.entities.iter().map(|e| e.id.as_str()).collect();
    let chain_set: HashSet<&str> = chain.iter().copied().collect();
    let expected_techniques: Vec<&str> = truth
        .expected
        .techniques
        .iter()
        .map(TechniqueId::as_str)
        .collect();
    let events = coverage(truth.events.iter().map(String::as_str), members);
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
        .then(|| in_order(&expected_techniques, chain));
    let complete = events.full() && entities.full() && techniques.full() && order_ok != Some(false);
    Completeness {
        events,
        entities,
        techniques,
        order_ok,
        complete,
    }
}

fn gate(name: &str, failures: Vec<String>) -> Gate {
    Gate {
        name: name.to_owned(),
        passed: failures.is_empty(),
        failures,
    }
}

fn incomplete_message(
    truth: &Truth<'_>,
    p: &IncidentBundle,
    c: &Completeness,
    chain: &[&str],
) -> String {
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
            .map(TechniqueId::as_str)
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
    fn severity_comparisons_rank_unknown_and_other_lowest() {
        assert!(at_least(SeverityId::Critical, SeverityId::High));
        assert!(at_least(SeverityId::High, SeverityId::High));
        assert!(!at_least(SeverityId::High, SeverityId::Critical));
        assert!(!at_least(SeverityId::Other, SeverityId::High));
        assert!(!at_least(SeverityId::Unknown, SeverityId::High));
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
        let v2 = Baseline::from_json(
            r#"{"report_version":"2","metrics":{"precision":{"high":{"value":1.0}}}}"#,
        )
        .unwrap();
        assert_eq!(v2.high_precision, Some(1.0));
        assert!(Baseline::from_json(r#"{"report_version":"2"}"#).is_err());
        assert!(
            Baseline::from_json(
                r#"{"report_version":"3","metrics":{"precision":{"high":{"value":1.0}}}}"#
            )
            .is_err()
        );
    }
}
