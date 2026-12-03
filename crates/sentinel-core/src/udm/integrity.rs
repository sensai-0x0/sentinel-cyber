//! The completeness invariant (ADR 0003, plan 0001): an [`Incident`] is closed under reference.
//!
//! Codes, check order and `object` conventions are shared with
//! `python/src/sentinel_cti/integrity.py`; never rename a code on one side alone.
//!
//! | code | `object` |
//! |---|---|
//! | `duplicate_id` | the duplicated ID (once per ID) |
//! | `finding_event_unresolved`, `finding_intel_unresolved` | the finding ID |
//! | `event_entity_unresolved` | the event ID |
//! | `technique_finding_unresolved` | the chain step's technique ID |
//! | `claim_evidence_unresolved`, `analysis_incident_mismatch` | the analysis note ID |
//! | `finding_technique_missing_from_chain` | the finding ID |
//! | `chain_out_of_order` | the technique ID of the step that goes back in time |
//! | `step_bounds_invalid` | the chain step's technique ID |
//! | `incident_bounds_invalid` | the incident ID (inverted bounds) or the event ID |
//! | `empty_triage_reasons`, `severity_not_forwardable` | the incident ID |
//!
//! Each unresolved reference is reported once per citing object, in document order.
//! Under the fail-open posture a violating incident is still forwarded, with a
//! `triage_reasons` entry from [`IntegrityViolation::as_reason`].

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::ids::python_strip;
use super::{EventId, EvidenceRef, FindingId, Incident, IndicatorId, TechniqueId};

/// A completeness rule an incident broke. Serialises to the shared `snake_case` code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ViolationCode {
    DuplicateId,
    FindingEventUnresolved,
    FindingIntelUnresolved,
    EventEntityUnresolved,
    TechniqueFindingUnresolved,
    ClaimEvidenceUnresolved,
    AnalysisIncidentMismatch,
    FindingTechniqueMissingFromChain,
    ChainOutOfOrder,
    StepBoundsInvalid,
    IncidentBoundsInvalid,
    EmptyTriageReasons,
    SeverityNotForwardable,
}

impl ViolationCode {
    pub const ALL: [Self; 13] = [
        Self::DuplicateId,
        Self::FindingEventUnresolved,
        Self::FindingIntelUnresolved,
        Self::EventEntityUnresolved,
        Self::TechniqueFindingUnresolved,
        Self::ClaimEvidenceUnresolved,
        Self::AnalysisIncidentMismatch,
        Self::FindingTechniqueMissingFromChain,
        Self::ChainOutOfOrder,
        Self::StepBoundsInvalid,
        Self::IncidentBoundsInvalid,
        Self::EmptyTriageReasons,
        Self::SeverityNotForwardable,
    ];

    /// The shared code string, e.g. `duplicate_id`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateId => "duplicate_id",
            Self::FindingEventUnresolved => "finding_event_unresolved",
            Self::FindingIntelUnresolved => "finding_intel_unresolved",
            Self::EventEntityUnresolved => "event_entity_unresolved",
            Self::TechniqueFindingUnresolved => "technique_finding_unresolved",
            Self::ClaimEvidenceUnresolved => "claim_evidence_unresolved",
            Self::AnalysisIncidentMismatch => "analysis_incident_mismatch",
            Self::FindingTechniqueMissingFromChain => "finding_technique_missing_from_chain",
            Self::ChainOutOfOrder => "chain_out_of_order",
            Self::StepBoundsInvalid => "step_bounds_invalid",
            Self::IncidentBoundsInvalid => "incident_bounds_invalid",
            Self::EmptyTriageReasons => "empty_triage_reasons",
            Self::SeverityNotForwardable => "severity_not_forwardable",
        }
    }
}

impl fmt::Display for ViolationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One broken rule: which, on what object, and why.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityViolation {
    pub code: ViolationCode,
    pub object: String,
    pub detail: String,
}

impl IntegrityViolation {
    fn new(code: ViolationCode, object: impl fmt::Display, detail: String) -> Self {
        Self {
            code,
            object: object.to_string(),
            detail,
        }
    }

    /// One-line form for a `triage_reasons` entry or a dead-letter reason.
    #[must_use]
    pub fn as_reason(&self) -> String {
        format!(
            "integrity {} on {}: {}",
            self.code, self.object, self.detail
        )
    }
}

impl fmt::Display for IntegrityViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}: {}", self.code, self.object, self.detail)
    }
}

/// Every completeness violation in `incident`; empty means closed under reference.
#[must_use]
pub fn check_integrity(incident: &Incident) -> Vec<IntegrityViolation> {
    let mut out = Vec::new();
    duplicate_ids(incident, &mut out);
    unresolved_references(incident, &mut out);
    analysis(incident, &mut out);
    chain(incident, &mut out);
    bounds(incident, &mut out);
    triage_reasons(incident, &mut out);
    out
}

/// [`check_integrity`] plus the wire rule that only `high` and `critical` are forwarded.
#[must_use]
pub fn check_wire(incident: &Incident) -> Vec<IntegrityViolation> {
    let mut out = check_integrity(incident);
    if !incident.severity.is_forwarded() {
        out.push(IntegrityViolation::new(
            ViolationCode::SeverityNotForwardable,
            &incident.id,
            format!(
                "severity {} is below high",
                severity_name(incident.severity)
            ),
        ));
    }
    out
}

fn severity_name(severity: crate::Severity) -> &'static str {
    match severity {
        crate::Severity::Informational => "informational",
        crate::Severity::Low => "low",
        crate::Severity::Medium => "medium",
        crate::Severity::High => "high",
        crate::Severity::Critical => "critical",
    }
}

/// References not in `members`, de-duplicated, in first-seen order.
fn missing<'a>(refs: impl IntoIterator<Item = &'a str>, members: &HashSet<&str>) -> Vec<&'a str> {
    let mut seen = HashSet::new();
    refs.into_iter()
        .filter(|r| seen.insert(*r) && !members.contains(r))
        .collect()
}

fn event_ids(incident: &Incident) -> impl Iterator<Item = &str> {
    incident.events.iter().map(|e| e.id.as_str())
}

fn entity_ids(incident: &Incident) -> impl Iterator<Item = &str> {
    incident.entities.iter().map(|e| e.id.as_str())
}

fn finding_ids(incident: &Incident) -> impl Iterator<Item = &str> {
    incident.findings.iter().map(|f| f.id.as_str())
}

fn indicator_ids(incident: &Incident) -> impl Iterator<Item = &str> {
    incident.indicators.iter().map(|i| i.id.as_str())
}

fn duplicate_ids(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    let all = event_ids(incident)
        .chain(entity_ids(incident))
        .chain(finding_ids(incident))
        .chain(indicator_ids(incident))
        .chain(incident.analysis.iter().flatten().map(|a| a.id.as_str()));
    // Counted in first-occurrence order, like Python's `Counter`.
    let mut order: Vec<&str> = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for id in all {
        let count = counts.entry(id).or_insert(0);
        if *count == 0 {
            order.push(id);
        }
        *count += 1;
    }
    for id in order {
        let count = counts.get(id).copied().unwrap_or(0);
        if count > 1 {
            out.push(IntegrityViolation::new(
                ViolationCode::DuplicateId,
                id,
                format!("appears {count} times"),
            ));
        }
    }
}

fn unresolved_references(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    let events: HashSet<&str> = event_ids(incident).collect();
    let entities: HashSet<&str> = entity_ids(incident).collect();
    let findings: HashSet<&str> = finding_ids(incident).collect();
    let indicators: HashSet<&str> = indicator_ids(incident).collect();

    for finding in &incident.findings {
        for r in missing(finding.event_refs.iter().map(EventId::as_str), &events) {
            out.push(IntegrityViolation::new(
                ViolationCode::FindingEventUnresolved,
                &finding.id,
                format!("event {r} is not a member of the incident"),
            ));
        }
        let intel = finding.intel_refs.iter().flatten().map(IndicatorId::as_str);
        for r in missing(intel, &indicators) {
            out.push(IntegrityViolation::new(
                ViolationCode::FindingIntelUnresolved,
                &finding.id,
                format!("indicator {r} is not carried by the incident"),
            ));
        }
    }
    for event in &incident.events {
        for r in missing(event.entities.iter().map(|l| l.entity.as_str()), &entities) {
            out.push(IntegrityViolation::new(
                ViolationCode::EventEntityUnresolved,
                &event.id,
                format!("entity {r} is not carried by the incident"),
            ));
        }
    }
    for step in &incident.techniques {
        for r in missing(step.finding_refs.iter().map(FindingId::as_str), &findings) {
            out.push(IntegrityViolation::new(
                ViolationCode::TechniqueFindingUnresolved,
                &step.technique,
                format!("finding {r} is not a member of the incident"),
            ));
        }
    }
}

fn analysis(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    let evidence: HashSet<&str> = event_ids(incident)
        .chain(entity_ids(incident))
        .chain(finding_ids(incident))
        .chain(indicator_ids(incident))
        .collect();
    for note in incident.analysis.iter().flatten() {
        if note.incident_ref != incident.id {
            out.push(IntegrityViolation::new(
                ViolationCode::AnalysisIncidentMismatch,
                &note.id,
                format!("incident_ref {} is not {}", note.incident_ref, incident.id),
            ));
        }
        let cited = note
            .claims
            .iter()
            .flat_map(|c| c.evidence_refs.iter().map(EvidenceRef::as_str));
        for r in missing(cited, &evidence) {
            out.push(IntegrityViolation::new(
                ViolationCode::ClaimEvidenceUnresolved,
                &note.id,
                format!("claim evidence {r} does not resolve inside the incident"),
            ));
        }
    }
}

fn chain(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    let chained: HashSet<&str> = incident
        .techniques
        .iter()
        .map(|s| s.technique.as_str())
        .collect();
    for finding in &incident.findings {
        for technique in missing(finding.techniques.iter().map(TechniqueId::as_str), &chained) {
            out.push(IntegrityViolation::new(
                ViolationCode::FindingTechniqueMissingFromChain,
                &finding.id,
                format!("technique {technique} has no chain step"),
            ));
        }
    }
    for pair in incident.techniques.windows(2) {
        if let [previous, step] = pair {
            if step.first_seen < previous.first_seen {
                out.push(IntegrityViolation::new(
                    ViolationCode::ChainOutOfOrder,
                    &step.technique,
                    format!(
                        "first_seen {} is before the preceding step {} at {}",
                        step.first_seen, previous.technique, previous.first_seen
                    ),
                ));
            }
        }
    }
    for step in &incident.techniques {
        if step.first_seen > step.last_seen {
            out.push(IntegrityViolation::new(
                ViolationCode::StepBoundsInvalid,
                &step.technique,
                format!(
                    "first_seen {} is after last_seen {}",
                    step.first_seen, step.last_seen
                ),
            ));
        }
    }
}

fn bounds(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    let (first, last) = (&incident.first_seen, &incident.last_seen);
    if first > last {
        out.push(IntegrityViolation::new(
            ViolationCode::IncidentBoundsInvalid,
            &incident.id,
            format!("first_seen {first} is after last_seen {last}"),
        ));
    }
    for event in &incident.events {
        if event.timestamp < *first || event.timestamp > *last {
            out.push(IntegrityViolation::new(
                ViolationCode::IncidentBoundsInvalid,
                &event.id,
                format!(
                    "timestamp {} is outside the incident bounds {first}..{last}",
                    event.timestamp
                ),
            ));
        }
    }
}

fn triage_reasons(incident: &Incident, out: &mut Vec<IntegrityViolation>) {
    // A list of blank strings explains nothing, so it counts as empty (invariant 3).
    if incident
        .triage_reasons
        .iter()
        .all(|r| python_strip(r).is_empty())
    {
        out.push(IntegrityViolation::new(
            ViolationCode::EmptyTriageReasons,
            &incident.id,
            "triage_reasons has no non-blank entry".to_owned(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Severity;
    use crate::udm::{EntityId, IncidentId, Timestamp};

    const INCIDENT: &str = include_str!("../../../../schemas/udm/v1/examples/incident.json");

    fn example() -> Incident {
        serde_json::from_str(INCIDENT).unwrap()
    }

    fn codes(violations: &[IntegrityViolation]) -> Vec<ViolationCode> {
        violations.iter().map(|v| v.code).collect()
    }

    /// Apply a mutation and return the violations, asserting exactly one code fires.
    fn only(code: ViolationCode, mutate: impl FnOnce(&mut Incident)) -> Vec<IntegrityViolation> {
        let mut incident = example();
        mutate(&mut incident);
        let violations = check_integrity(&incident);
        assert!(!violations.is_empty(), "{code} did not fire");
        assert!(
            violations.iter().all(|v| v.code == code),
            "expected only {code}, got {violations:?}"
        );
        violations
    }

    fn ts(s: &str) -> Timestamp {
        Timestamp::try_from(s).unwrap()
    }

    #[test]
    fn example_incident_is_clean() {
        let incident = example();
        assert_eq!(check_integrity(&incident), []);
        assert_eq!(check_wire(&incident), []);
    }

    #[test]
    fn codes_serialise_to_shared_strings() {
        for code in ViolationCode::ALL {
            assert_eq!(serde_json::to_value(code).unwrap(), code.as_str());
        }
        assert_eq!(
            serde_json::to_value(ViolationCode::FindingTechniqueMissingFromChain).unwrap(),
            "finding_technique_missing_from_chain"
        );
    }

    #[test]
    fn duplicate_id() {
        let v = only(ViolationCode::DuplicateId, |i| {
            let dup = i.entities[0].clone();
            i.entities.push(dup.clone());
            i.entities.push(dup);
        });
        assert_eq!(v.len(), 1, "reported once per duplicated ID");
        assert_eq!(v[0].object, "ent--49a6a66e-c028-567a-a6a9-062d5713fd18");
        assert_eq!(v[0].detail, "appears 3 times");
    }

    #[test]
    fn finding_event_unresolved() {
        let v = only(ViolationCode::FindingEventUnresolved, |i| {
            let unknown: EventId = "evt--00000000-0000-5000-8000-000000000000".parse().unwrap();
            i.findings[0].event_refs.push(unknown.clone());
            i.findings[0].event_refs.push(unknown);
        });
        assert_eq!(v.len(), 1, "de-duplicated per citing finding");
        assert_eq!(v[0].object, "fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35");
    }

    #[test]
    fn finding_intel_unresolved() {
        let v = only(ViolationCode::FindingIntelUnresolved, |i| {
            i.indicators.clear();
        });
        assert_eq!(v[0].object, "fnd--dca221f6-f2a5-510e-9380-386cf8428af5");
    }

    #[test]
    fn event_entity_unresolved() {
        // DC01 is linked by three events, so removing it fires once per citing event.
        let v = only(ViolationCode::EventEntityUnresolved, |i| {
            i.entities
                .retain(|e| e.id.as_str() != "ent--51c65a49-8eb6-56cb-9cf0-6135919c6ac9");
        });
        assert_eq!(v.len(), 3);
    }

    #[test]
    fn technique_finding_unresolved() {
        let v = only(ViolationCode::TechniqueFindingUnresolved, |i| {
            let unknown: FindingId = "fnd--00000000-0000-5000-8000-000000000000".parse().unwrap();
            i.techniques[0].finding_refs.push(unknown);
        });
        assert_eq!(v[0].object, "T1059.001");
    }

    #[test]
    fn claim_evidence_unresolved() {
        let v = only(ViolationCode::ClaimEvidenceUnresolved, |i| {
            let unknown: EntityId = "ent--00000000-0000-5000-8000-000000000000".parse().unwrap();
            i.analysis.as_mut().unwrap()[0].claims[0]
                .evidence_refs
                .push(EvidenceRef::Entity(unknown));
        });
        assert_eq!(v[0].object, "ana--67aec873-c83a-5458-8962-37e638ee6955");
    }

    #[test]
    fn analysis_incident_mismatch() {
        let v = only(ViolationCode::AnalysisIncidentMismatch, |i| {
            let other: IncidentId = "inc--00000000-0000-5000-8000-000000000000".parse().unwrap();
            i.analysis.as_mut().unwrap()[0].incident_ref = other;
        });
        assert_eq!(v[0].object, "ana--67aec873-c83a-5458-8962-37e638ee6955");
    }

    #[test]
    fn finding_technique_missing_from_chain() {
        let v = only(ViolationCode::FindingTechniqueMissingFromChain, |i| {
            i.findings[0].techniques.push("T1027".parse().unwrap());
        });
        assert_eq!(v[0].object, "fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35");
    }

    #[test]
    fn chain_out_of_order() {
        // Steps become T1003.001 (09:20:41), T1071.001 (09:12:05), T1059.001 (09:12:03):
        // each later step goes back in time.
        let v = only(ViolationCode::ChainOutOfOrder, |i| i.techniques.swap(0, 2));
        let objects: Vec<&str> = v.iter().map(|v| v.object.as_str()).collect();
        assert_eq!(objects, ["T1071.001", "T1059.001"]);
    }

    #[test]
    fn tied_first_seen_is_in_order() {
        // The example's last three steps share first_seen; any order among them is fine.
        let mut incident = example();
        incident.techniques.swap(3, 5);
        assert_eq!(check_integrity(&incident), []);
    }

    #[test]
    fn step_bounds_invalid() {
        let v = only(ViolationCode::StepBoundsInvalid, |i| {
            i.techniques[5].last_seen = ts("2026-11-20T09:34:09Z");
        });
        assert_eq!(v[0].object, "T1569.002");
    }

    #[test]
    fn incident_bounds_inverted() {
        let mut incident = example();
        std::mem::swap(&mut incident.first_seen, &mut incident.last_seen);
        let v = check_integrity(&incident);
        assert!(
            v.iter()
                .all(|v| v.code == ViolationCode::IncidentBoundsInvalid)
        );
        assert_eq!(v[0].object, incident.id.as_str());
    }

    #[test]
    fn incident_bounds_exclude_member_event() {
        let v = only(ViolationCode::IncidentBoundsInvalid, |i| {
            i.last_seen = ts("2026-11-20T09:34:14Z");
        });
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].object, "evt--d0748dd3-3cd8-5411-bd7e-279315d02391");
    }

    #[test]
    fn empty_triage_reasons() {
        only(ViolationCode::EmptyTriageReasons, |i| {
            i.triage_reasons.clear();
        });
        only(ViolationCode::EmptyTriageReasons, |i| {
            i.triage_reasons = vec![String::new(), " \t\u{1f}".to_owned()];
        });
    }

    #[test]
    fn severity_not_forwardable_is_wire_only() {
        let mut incident = example();
        incident.severity = Severity::Medium;
        assert_eq!(check_integrity(&incident), []);
        let v = check_wire(&incident);
        assert_eq!(codes(&v), [ViolationCode::SeverityNotForwardable]);
        assert_eq!(v[0].detail, "severity medium is below high");
        incident.severity = Severity::High;
        assert_eq!(check_wire(&incident), []);
    }

    #[test]
    fn low_severity_members_are_not_violations() {
        // "Nothing left behind": a low step of a critical chain is carried, not filtered.
        let incident = example();
        assert!(incident.events.iter().any(|e| {
            e.triage
                .as_ref()
                .is_some_and(|t| t.severity == Severity::Low)
        }));
        assert_eq!(check_wire(&incident), []);
    }

    #[test]
    fn as_reason_names_code_and_object() {
        let v = only(ViolationCode::FindingIntelUnresolved, |i| {
            i.indicators.clear();
        });
        assert_eq!(
            v[0].as_reason(),
            "integrity finding_intel_unresolved on fnd--dca221f6-f2a5-510e-9380-386cf8428af5: \
             indicator ind--ea041832-7ba2-5fe8-bba7-e21c33a5c993 is not carried by the incident"
        );
    }
}
