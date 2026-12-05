"""Integrity v2 for an :class:`~sentinel_udm.model.IncidentBundle` (plan 0002).

The table: docs/developer/data-model.md section 8.

Codes, semantics, the ``object`` reported and the reporting order are shared with the Rust mirror
(``sentinel_core::udm::integrity``) and appear in harness reports. Never change them here alone.

Order: checks run in the table order of :class:`ViolationCode`; within a check, violations follow
member order inside the bundle. Each missing reference is reported once per citing object.

Member IDs: events and findings by ``metadata.uid``, entities, indicators and analysis notes by
``id``. A finding's technique is ``sub_technique.uid`` if present, else ``technique.uid``, for each
entry of ``finding_info.attacks``.

What ``Violation.object`` is, per code:

========================================  ==========================================================
code                                      object
========================================  ==========================================================
duplicate_id                              the duplicated member ID (reported once, at first sight)
incident_id_mismatch                      the bundle ID
finding_uid_mismatch                      the finding's ``metadata.uid``
type_uid_mismatch                         the event / finding / incident ``metadata.uid``
origin_mismatch                           the event / finding / incident ``metadata.uid``, or the
                                          indicator ``id``
incident_finding_mismatch                 the bundle ID
finding_event_unresolved                  the finding's ``metadata.uid``
finding_intel_unresolved                  the finding's ``metadata.uid``
event_entity_unresolved                   the event's ``metadata.uid``
technique_finding_unresolved              the chain step's technique ID
claim_evidence_unresolved                 the analysis note ID
analysis_incident_mismatch                the analysis note ID
finding_technique_missing_from_chain      the finding's ``metadata.uid``
chain_out_of_order                        the technique ID of the step that goes back in time
step_bounds_invalid                       the chain step's technique ID
incident_bounds_invalid                   the bundle ID (inverted bounds), or the event's
                                          ``metadata.uid`` (event outside the bounds)
severity_below_member                     the bundle ID, once per finding ranked above the incident
empty_triage_reasons                      the bundle ID
severity_not_forwardable                  the bundle ID (``check_wire`` only)
========================================  ==========================================================

Where a row names several kinds of object, they are checked in the order the row names them:
events, then findings, then the incident, then indicators. Severities compare by
:func:`~sentinel_udm.primitives.severity_rank`: Unknown (0) and Other (99) rank lowest.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise
from typing import TYPE_CHECKING

from sentinel_udm.model import entity_type_of_observable
from sentinel_udm.primitives import (
    FORWARDED_SEVERITY_IDS,
    ORIGIN_LABEL_PREFIX,
    SEVERITY_NAMES,
    parse_timestamp,
    severity_rank,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from sentinel_udm.model import EntityType, IncidentBundle
    from sentinel_udm.ocsf import BaseEvent


class ViolationCode(StrEnum):
    """The Integrity v2 table, in order (docs/developer/data-model.md section 8).

    The order is the reporting order.
    """

    DUPLICATE_ID = "duplicate_id"
    INCIDENT_ID_MISMATCH = "incident_id_mismatch"
    FINDING_UID_MISMATCH = "finding_uid_mismatch"
    TYPE_UID_MISMATCH = "type_uid_mismatch"
    ORIGIN_MISMATCH = "origin_mismatch"
    INCIDENT_FINDING_MISMATCH = "incident_finding_mismatch"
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
    SEVERITY_BELOW_MEMBER = "severity_below_member"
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


def check_integrity(bundle: IncidentBundle) -> list[Violation]:
    """Every integrity violation in ``bundle``. Empty means closed under reference."""
    return [
        *_duplicate_ids(bundle),
        *_incident_id(bundle),
        *_finding_uids(bundle),
        *_type_uids(bundle),
        *_origins(bundle),
        *_incident_findings(bundle),
        *_finding_events(bundle),
        *_finding_intel(bundle),
        *_event_entities(bundle),
        *_technique_findings(bundle),
        *_claim_evidence(bundle),
        *_analysis_incident(bundle),
        *_finding_techniques_in_chain(bundle),
        *_chain_order(bundle),
        *_step_bounds(bundle),
        *_incident_bounds(bundle),
        *_severity_below_member(bundle),
        *_triage_reasons(bundle),
    ]


def check_wire(bundle: IncidentBundle) -> list[Violation]:
    """:func:`check_integrity` plus the wire rule: only High (4) and Critical (5) are forwarded."""
    violations = check_integrity(bundle)
    severity = bundle.incident.severity_id
    if severity not in FORWARDED_SEVERITY_IDS:
        violations.append(
            Violation(
                ViolationCode.SEVERITY_NOT_FORWARDABLE,
                bundle.id,
                f"severity_id {severity} ({SEVERITY_NAMES[severity]}) is not High or Critical",
            )
        )
    return violations


# ------------------------------------------------------------------------------------ helpers


def _missing(refs: Iterable[str], members: set[str]) -> list[str]:
    """References not in ``members``, de-duplicated, in first-seen order."""
    return [ref for ref in dict.fromkeys(refs) if ref not in members]


def _event_ids(bundle: IncidentBundle) -> set[str]:
    return {e.metadata.uid for e in bundle.events}


def _finding_ids(bundle: IncidentBundle) -> set[str]:
    return {f.metadata.uid for f in bundle.findings}


# ------------------------------------------------------------------------------------- checks


def _duplicate_ids(bundle: IncidentBundle) -> Iterator[Violation]:
    member_ids = [
        *(e.metadata.uid for e in bundle.events),
        *(f.metadata.uid for f in bundle.findings),
        *(e.id for e in bundle.entities),
        *(i.id for i in bundle.indicators),
        *(a.id for a in bundle.analysis or ()),
    ]
    for member_id, count in Counter(member_ids).items():
        if count > 1:
            yield Violation(ViolationCode.DUPLICATE_ID, member_id, f"appears {count} times")


def _incident_id(bundle: IncidentBundle) -> Iterator[Violation]:
    if bundle.id != bundle.incident.uid:
        yield Violation(
            ViolationCode.INCIDENT_ID_MISMATCH,
            bundle.id,
            f"incident.metadata.uid {bundle.incident.uid} is not the bundle id",
        )


def _finding_uids(bundle: IncidentBundle) -> Iterator[Violation]:
    for finding in bundle.findings:
        if finding.metadata.uid != finding.finding_info.uid:
            yield Violation(
                ViolationCode.FINDING_UID_MISMATCH,
                finding.metadata.uid,
                f"finding_info.uid {finding.finding_info.uid} is not metadata.uid",
            )


def _type_uids(bundle: IncidentBundle) -> Iterator[Violation]:
    objects: list[BaseEvent] = [*bundle.events, *bundle.findings, bundle.incident]
    for obj in objects:
        if obj.type_uid != obj.expected_type_uid:
            yield Violation(
                ViolationCode.TYPE_UID_MISMATCH,
                obj.uid,
                f"type_uid {obj.type_uid} is not class_uid*100 + activity_id "
                f"= {obj.expected_type_uid}",
            )


def _origins(bundle: IncidentBundle) -> Iterator[Violation]:
    expected = f"{ORIGIN_LABEL_PREFIX}{bundle.origin}"
    labelled: list[tuple[str, tuple[str, ...]]] = [
        *((e.uid, e.metadata.labels) for e in bundle.events),
        *((f.uid, f.metadata.labels) for f in bundle.findings),
        (bundle.incident.uid, bundle.incident.metadata.labels),
        *((i.id, i.labels) for i in bundle.indicators),
    ]
    for object_id, labels in labelled:
        if any(label.startswith(ORIGIN_LABEL_PREFIX) and label != expected for label in labels):
            # Labels are not echoed: on indicators they come from outside Sentinel.
            yield Violation(
                ViolationCode.ORIGIN_MISMATCH,
                object_id,
                f"carries an origin label other than {expected}",
            )


def _incident_findings(bundle: IncidentBundle) -> Iterator[Violation]:
    listed = {info.uid for info in bundle.incident.finding_info_list}
    members = _finding_ids(bundle)
    if listed != members:
        parts = []
        if unlisted := sorted(members - listed):
            parts.append(f"member findings not in finding_info_list: {', '.join(unlisted)}")
        if extra := sorted(listed - members):
            parts.append(f"finding_info_list entries not carried: {', '.join(extra)}")
        yield Violation(ViolationCode.INCIDENT_FINDING_MISMATCH, bundle.id, "; ".join(parts))


def _finding_events(bundle: IncidentBundle) -> Iterator[Violation]:
    events = _event_ids(bundle)
    for finding in bundle.findings:
        refs = (r.uid for r in finding.finding_info.related_events)
        for ref in _missing(refs, events):
            yield Violation(
                ViolationCode.FINDING_EVENT_UNRESOLVED,
                finding.uid,
                f"related event {ref} is not a member of the incident",
            )


def _finding_intel(bundle: IncidentBundle) -> Iterator[Violation]:
    indicators = {i.id for i in bundle.indicators}
    for finding in bundle.findings:
        for ref in _missing((o.uid for o in finding.osint or ()), indicators):
            yield Violation(
                ViolationCode.FINDING_INTEL_UNRESOLVED,
                finding.uid,
                f"indicator {ref} is not carried by the incident",
            )


def _event_entities(bundle: IncidentBundle) -> Iterator[Violation]:
    # ADR 0012 §4: an observable resolves to an entity whose type is the one its (name, type_id)
    # derives, with the same observable_type_id and key. No derived type resolves to nothing.
    entities = {(e.type, e.observable_type_id, e.key) for e in bundle.entities}
    for event in bundle.events:
        # First position of each distinct (derived type, type_id, value). The name and value are
        # event content, so the detail names the observable's position and type_id only.
        first_seen: dict[tuple[EntityType | None, int, str], int] = {}
        for index, observable in enumerate(event.observables):
            entity_type = entity_type_of_observable(observable.name, observable.type_id)
            first_seen.setdefault((entity_type, observable.type_id, observable.value), index)
        for (entity_type, type_id, value), index in first_seen.items():
            if entity_type is None or (entity_type, type_id, value) not in entities:
                yield Violation(
                    ViolationCode.EVENT_ENTITY_UNRESOLVED,
                    event.uid,
                    f"observables[{index}] (type_id {type_id}) resolves to no entity",
                )


def _technique_findings(bundle: IncidentBundle) -> Iterator[Violation]:
    findings = _finding_ids(bundle)
    for step in bundle.chain:
        for ref in _missing(step.finding_refs, findings):
            yield Violation(
                ViolationCode.TECHNIQUE_FINDING_UNRESOLVED,
                step.technique,
                f"finding {ref} is not a member of the incident",
            )


def evidence_ids(bundle: IncidentBundle) -> set[str]:
    """Every ID an analysis claim may cite: member events, entities, findings and indicators."""
    return {
        *_event_ids(bundle),
        *(e.id for e in bundle.entities),
        *_finding_ids(bundle),
        *(i.id for i in bundle.indicators),
    }


def _claim_evidence(bundle: IncidentBundle) -> Iterator[Violation]:
    evidence = evidence_ids(bundle)
    for note in bundle.analysis or ():
        cited = (ref for claim in note.claims for ref in claim.evidence_refs)
        for ref in _missing(cited, evidence):
            yield Violation(
                ViolationCode.CLAIM_EVIDENCE_UNRESOLVED,
                note.id,
                f"claim evidence {ref} does not resolve inside the incident",
            )


def _analysis_incident(bundle: IncidentBundle) -> Iterator[Violation]:
    for note in bundle.analysis or ():
        if note.incident_ref != bundle.id:
            yield Violation(
                ViolationCode.ANALYSIS_INCIDENT_MISMATCH,
                note.id,
                f"incident_ref {note.incident_ref} is not {bundle.id}",
            )


def _finding_techniques_in_chain(bundle: IncidentBundle) -> Iterator[Violation]:
    for finding in bundle.findings:
        for technique in finding.techniques:
            covered = any(
                step.technique == technique and finding.uid in step.finding_refs
                for step in bundle.chain
            )
            if not covered:
                yield Violation(
                    ViolationCode.FINDING_TECHNIQUE_MISSING_FROM_CHAIN,
                    finding.uid,
                    f"technique {technique} has no chain step citing this finding",
                )


def _chain_order(bundle: IncidentBundle) -> Iterator[Violation]:
    for previous, step in pairwise(bundle.chain):
        if parse_timestamp(step.first_seen) < parse_timestamp(previous.first_seen):
            yield Violation(
                ViolationCode.CHAIN_OUT_OF_ORDER,
                step.technique,
                f"first_seen {step.first_seen} is before the preceding step "
                f"{previous.technique} at {previous.first_seen}",
            )


def _step_bounds(bundle: IncidentBundle) -> Iterator[Violation]:
    for step in bundle.chain:
        if parse_timestamp(step.first_seen) > parse_timestamp(step.last_seen):
            yield Violation(
                ViolationCode.STEP_BOUNDS_INVALID,
                step.technique,
                f"first_seen {step.first_seen} is after last_seen {step.last_seen}",
            )


def _incident_bounds(bundle: IncidentBundle) -> Iterator[Violation]:
    incident = bundle.incident
    start, end = incident.start_time, incident.end_time
    if start > end:
        yield Violation(
            ViolationCode.INCIDENT_BOUNDS_INVALID,
            bundle.id,
            f"start_time {start} is after end_time {end}",
        )
    for event in bundle.events:
        if not start <= event.time <= end:
            yield Violation(
                ViolationCode.INCIDENT_BOUNDS_INVALID,
                event.uid,
                f"time {event.time} is outside the incident bounds {start}..{end}",
            )


def _severity_below_member(bundle: IncidentBundle) -> Iterator[Violation]:
    incident_severity = bundle.incident.severity_id
    for finding in bundle.findings:
        if severity_rank(incident_severity) < severity_rank(finding.severity_id):
            yield Violation(
                ViolationCode.SEVERITY_BELOW_MEMBER,
                bundle.id,
                f"incident severity_id {incident_severity} is below member finding "
                f"{finding.uid} at {finding.severity_id}",
            )


def _triage_reasons(bundle: IncidentBundle) -> Iterator[Violation]:
    # A list of blank strings explains nothing, so it counts as empty (invariant 4).
    if not any(reason.strip() for reason in bundle.triage_reasons):
        yield Violation(
            ViolationCode.EMPTY_TRIAGE_REASONS,
            bundle.id,
            "triage_reasons has no non-blank entry",
        )
