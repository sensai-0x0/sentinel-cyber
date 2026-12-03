"""Completeness invariant for an :class:`~sentinel_cti.udm.Incident` (ADR 0003, plan 0001).

An Incident is *closed under reference*: everything it cites travels with it. The violation
codes are shared with the Rust checker in ``sentinel-core`` and appear in harness reports, so
they must never be renamed here alone.

Conventions for ``Violation.object`` (what the violation is attached to):

==========================================  ===================================================
code                                        object
==========================================  ===================================================
``duplicate_id``                            the duplicated ID
``finding_event_unresolved``                the finding ID
``finding_intel_unresolved``                the finding ID
``event_entity_unresolved``                 the event ID
``technique_finding_unresolved``            the chain step's technique ID
``claim_evidence_unresolved``               the analysis note ID
``analysis_incident_mismatch``              the analysis note ID
``finding_technique_missing_from_chain``    the finding ID
``chain_out_of_order``                      the technique ID of the step that goes back in time
``step_bounds_invalid``                     the chain step's technique ID
``incident_bounds_invalid``                 the incident ID (inverted bounds) or the event ID
``empty_triage_reasons``                    the incident ID
``severity_not_forwardable``                the incident ID
==========================================  ===================================================

Each unresolved reference is reported once per citing object, in document order.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from sentinel_cti.udm import Incident


class ViolationCode(StrEnum):
    DUPLICATE_ID = "duplicate_id"
    FINDING_EVENT_UNRESOLVED = "finding_event_unresolved"
    FINDING_INTEL_UNRESOLVED = "finding_intel_unresolved"
    EVENT_ENTITY_UNRESOLVED = "event_entity_unresolved"
    TECHNIQUE_FINDING_UNRESOLVED = "technique_finding_unresolved"
    CLAIM_EVIDENCE_UNRESOLVED = "claim_evidence_unresolved"
    ANALYSIS_INCIDENT_MISMATCH = "analysis_incident_mismatch"
    FINDING_TECHNIQUE_MISSING_FROM_CHAIN = "finding_technique_missing_from_chain"
    CHAIN_OUT_OF_ORDER = "chain_out_of_order"
    STEP_BOUNDS_INVALID = "step_bounds_invalid"
    INCIDENT_BOUNDS_INVALID = "incident_bounds_invalid"
    EMPTY_TRIAGE_REASONS = "empty_triage_reasons"
    SEVERITY_NOT_FORWARDABLE = "severity_not_forwardable"


@dataclass(frozen=True, slots=True)
class Violation:
    code: ViolationCode
    object: str
    detail: str

    def as_reason(self) -> str:
        """One-line form for a ``triage_reasons`` entry or a dead-letter reason."""
        return f"integrity {self.code} on {self.object}: {self.detail}"


def check_integrity(incident: Incident) -> list[Violation]:
    """Every completeness violation in ``incident``; empty means closed under reference."""
    return [
        *_duplicate_ids(incident),
        *_unresolved_references(incident),
        *_analysis(incident),
        *_chain(incident),
        *_bounds(incident),
        *_triage_reasons(incident),
    ]


def check_wire(incident: Incident) -> list[Violation]:
    """:func:`check_integrity` plus the wire rule that only high and critical are forwarded."""
    violations = check_integrity(incident)
    if not incident.severity.is_forwardable:
        violations.append(
            Violation(
                ViolationCode.SEVERITY_NOT_FORWARDABLE,
                incident.id,
                f"severity {incident.severity} is below high",
            )
        )
    return violations


def _missing(refs: Iterable[str], members: set[str]) -> list[str]:
    """References not in ``members``, de-duplicated, in first-seen order."""
    return [ref for ref in dict.fromkeys(refs) if ref not in members]


def _duplicate_ids(incident: Incident) -> Iterator[Violation]:
    ids = [
        *(e.id for e in incident.events),
        *(e.id for e in incident.entities),
        *(f.id for f in incident.findings),
        *(i.id for i in incident.indicators),
        *(a.id for a in incident.analysis or ()),
    ]
    for member_id, count in Counter(ids).items():
        if count > 1:
            yield Violation(ViolationCode.DUPLICATE_ID, member_id, f"appears {count} times")


def _unresolved_references(incident: Incident) -> Iterator[Violation]:
    event_ids = {e.id for e in incident.events}
    entity_ids = {e.id for e in incident.entities}
    finding_ids = {f.id for f in incident.findings}
    indicator_ids = {i.id for i in incident.indicators}

    for finding in incident.findings:
        for ref in _missing(finding.event_refs, event_ids):
            yield Violation(
                ViolationCode.FINDING_EVENT_UNRESOLVED,
                finding.id,
                f"event {ref} is not a member of the incident",
            )
        for ref in _missing(finding.intel_refs or (), indicator_ids):
            yield Violation(
                ViolationCode.FINDING_INTEL_UNRESOLVED,
                finding.id,
                f"indicator {ref} is not carried by the incident",
            )
    for event in incident.events:
        for ref in _missing((link.ref for link in event.entities), entity_ids):
            yield Violation(
                ViolationCode.EVENT_ENTITY_UNRESOLVED,
                event.id,
                f"entity {ref} is not carried by the incident",
            )
    for step in incident.techniques:
        for ref in _missing(step.finding_refs, finding_ids):
            yield Violation(
                ViolationCode.TECHNIQUE_FINDING_UNRESOLVED,
                step.technique,
                f"finding {ref} is not a member of the incident",
            )


def _analysis(incident: Incident) -> Iterator[Violation]:
    evidence = {
        *(e.id for e in incident.events),
        *(e.id for e in incident.entities),
        *(f.id for f in incident.findings),
        *(i.id for i in incident.indicators),
    }
    for note in incident.analysis or ():
        if note.incident_ref != incident.id:
            yield Violation(
                ViolationCode.ANALYSIS_INCIDENT_MISMATCH,
                note.id,
                f"incident_ref {note.incident_ref} is not {incident.id}",
            )
        cited = (ref for claim in note.claims for ref in claim.evidence_refs)
        for ref in _missing(cited, evidence):
            yield Violation(
                ViolationCode.CLAIM_EVIDENCE_UNRESOLVED,
                note.id,
                f"claim evidence {ref} does not resolve inside the incident",
            )


def _chain(incident: Incident) -> Iterator[Violation]:
    chained = {step.technique for step in incident.techniques}
    for finding in incident.findings:
        for technique in _missing(finding.techniques, chained):
            yield Violation(
                ViolationCode.FINDING_TECHNIQUE_MISSING_FROM_CHAIN,
                finding.id,
                f"technique {technique} has no chain step",
            )
    steps = incident.techniques
    for previous, step in pairwise(steps):
        if step.first_seen < previous.first_seen:
            yield Violation(
                ViolationCode.CHAIN_OUT_OF_ORDER,
                step.technique,
                f"first_seen {step.first_seen.isoformat()} is before the preceding step "
                f"{previous.technique} at {previous.first_seen.isoformat()}",
            )
    for step in steps:
        if step.first_seen > step.last_seen:
            yield Violation(
                ViolationCode.STEP_BOUNDS_INVALID,
                step.technique,
                f"first_seen {step.first_seen.isoformat()} is after "
                f"last_seen {step.last_seen.isoformat()}",
            )


def _bounds(incident: Incident) -> Iterator[Violation]:
    first, last = incident.first_seen, incident.last_seen
    if first > last:
        yield Violation(
            ViolationCode.INCIDENT_BOUNDS_INVALID,
            incident.id,
            f"first_seen {first.isoformat()} is after last_seen {last.isoformat()}",
        )
    for event in incident.events:
        if not first <= event.timestamp <= last:
            yield Violation(
                ViolationCode.INCIDENT_BOUNDS_INVALID,
                event.id,
                f"timestamp {event.timestamp.isoformat()} is outside the incident bounds "
                f"{first.isoformat()}..{last.isoformat()}",
            )


def _triage_reasons(incident: Incident) -> Iterator[Violation]:
    # A list of blank strings explains nothing, so it counts as empty (invariant 3).
    if not any(reason.strip() for reason in incident.triage_reasons):
        yield Violation(
            ViolationCode.EMPTY_TRIAGE_REASONS,
            incident.id,
            "triage_reasons has no non-blank entry",
        )
