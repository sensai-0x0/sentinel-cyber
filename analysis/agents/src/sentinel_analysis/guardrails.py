"""Guardrails on analyst output, enforced in code (ADR 0004, ``.agents/rules/analysis.md``).

:func:`apply_note` is the only way an :class:`~sentinel_udm.AnalysisNote` enters an incident
bundle. It returns a **new** bundle and never mutates its input. The rules:

* **Citations resolve.** Every claim's evidence must be a member event, entity, finding or
  indicator of this bundle, and ``incident_ref`` must be this bundle. Otherwise the whole note is
  rejected (:class:`NoteRejectedError`); no part of it is kept.
* **Severity is raise-only.** A proposal above the incident severity raises it, capped at
  Critical (5) so a raise can never make an incident unforwardable, and appends a triage reason
  naming the analyst. Lower, equal, Unknown (0) and Other (99) proposals are ignored.
* **Membership is append-only.** The note is appended to ``analysis``; every existing member,
  including earlier notes, is kept. Re-applying an identical note is a no-op (idempotent
  redelivery); a different note under an existing ID is rejected, so nothing can be replaced.
* **Proposals stay proposals.** Technique proposals and hunt queries are stored on the note as
  written. Nothing here, or anywhere in this package, executes a hunt query.

Rejection reasons carry codes and IDs only, never claim text or event content.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Final

from sentinel_udm import IncidentBundle, dump
from sentinel_udm.integrity import evidence_ids
from sentinel_udm.primitives import SEVERITY_NAMES, severity_rank

if TYPE_CHECKING:
    from sentinel_udm import AnalysisNote

CRITICAL: Final = 5
_UNRANKED: Final = frozenset({0, 99})  # Unknown and Other: never a raise target
_MAX_REPORTED_IDS: Final = 5
# The analyst name is written into a triage reason that reaches OpenCTI: keep it to a plain token.
_SAFE_ANALYST_NAME: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")


class NoteRejectedError(ValueError):
    """The note breaks a guardrail and is discarded as a whole."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason


def raised_severity(current: int, proposal: int | None) -> int | None:
    """The severity a proposal raises ``current`` to, or ``None`` if it does not raise it."""
    if proposal is None or proposal in _UNRANKED:
        return None
    target = min(proposal, CRITICAL)
    return target if target > severity_rank(current) else None


def apply_note(bundle: IncidentBundle, note: AnalysisNote) -> IncidentBundle:
    """``bundle`` plus ``note``, under the guardrails above. Raises :class:`NoteRejectedError`."""
    _check_note(bundle, note)

    existing = next((n for n in bundle.analysis or () if n.id == note.id), None)
    if existing is not None:
        if existing != note:
            raise NoteRejectedError(
                "note_id_conflict",
                f"note {note.id} already exists with different content; notes are never replaced",
            )
        return bundle.model_copy(deep=True)

    data = dump(bundle)  # a fresh JSON tree: editing it cannot touch the input
    data["analysis"] = [*data.get("analysis", []), dump(note)]

    incident = data["incident"]
    current = bundle.incident.severity_id
    if (target := raised_severity(current, note.severity_proposal_id)) is not None:
        reason = (
            f"severity raised from {SEVERITY_NAMES[current]} ({current}) to "
            f"{SEVERITY_NAMES[target]} ({target}) by analyst {note.analyst.name} "
            f"{note.analyst.version} (note {note.id})"
        )
        incident["severity_id"] = target
        incident["severity"] = SEVERITY_NAMES[target]
        incident["desc"] = f"{incident['desc']}\n- {reason}"
        data["triage_reasons"] = [*data["triage_reasons"], reason]

    result = IncidentBundle.model_validate(data)
    _check_append_only(bundle, result)
    return result


def _check_note(bundle: IncidentBundle, note: AnalysisNote) -> None:
    if note.incident_ref != bundle.id:
        raise NoteRejectedError(
            "analysis_incident_mismatch",
            f"note {note.id} is for {note.incident_ref}, not {bundle.id}",
        )
    if not _SAFE_ANALYST_NAME.match(note.analyst.name):
        raise NoteRejectedError(
            "analyst_name_unsafe", f"note {note.id} has an unusable analyst name"
        )
    members = evidence_ids(bundle)
    cited = dict.fromkeys(ref for claim in note.claims for ref in claim.evidence_refs)
    if unresolved := [ref for ref in cited if ref not in members]:
        shown = ", ".join(unresolved[:_MAX_REPORTED_IDS])
        more = len(unresolved) - _MAX_REPORTED_IDS
        suffix = f" (+{more} more)" if more > 0 else ""
        raise NoteRejectedError(
            "claim_evidence_unresolved",
            f"note {note.id} cites IDs outside the incident: {shown}{suffix}",
        )


def _member_ids(bundle: IncidentBundle) -> set[str]:
    return {
        *(e.uid for e in bundle.events),
        *(f.uid for f in bundle.findings),
        *(e.id for e in bundle.entities),
        *(i.id for i in bundle.indicators),
        *(n.id for n in bundle.analysis or ()),
    }


def _check_append_only(before: IncidentBundle, after: IncidentBundle) -> None:
    """Defence in depth: the result must keep every member and never lower severity."""
    if not _member_ids(before) <= _member_ids(after) or len(after.chain) != len(before.chain):
        raise NoteRejectedError("membership_not_append_only", f"bundle {before.id} lost a member")
    if severity_rank(after.incident.severity_id) < severity_rank(before.incident.severity_id):
        raise NoteRejectedError("severity_lowered", f"bundle {before.id} severity would drop")
