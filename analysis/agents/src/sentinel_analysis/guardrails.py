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
* **Output is inert.** Model text (summary, claim statements, hunt purposes) is stripped of
  markdown links and images, HTML and URLs before it is stored (:mod:`sentinel_analysis.sanitise`).
  Hunt queries themselves are kept exactly as written: they are data for a human, never rendered.
* **Only checked tokens reach a reason.** The triage reason names the analyst by ``name`` and
  ``version``, both re-checked here as safe tokens, and the note by its validated ID. The model ID
  and any model text never enter it.
* **Proposals stay proposals.** Technique proposals and hunt queries are stored on the note as
  written. Nothing here, or anywhere in this package, executes a hunt query.

Rejection reasons carry codes and IDs only, never claim text or event content.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError

from sentinel_analysis.sanitise import sanitise_text
from sentinel_udm import AnalysisNote, IncidentBundle, dump
from sentinel_udm.integrity import evidence_ids
from sentinel_udm.model import Claim, HuntQuery
from sentinel_udm.primitives import SAFE_TOKEN_PATTERN, SEVERITY_NAMES, severity_rank

if TYPE_CHECKING:
    from pydantic import BaseModel

CRITICAL: Final = 5
_UNRANKED: Final = frozenset({0, 99})  # Unknown and Other: never a raise target
_MAX_REPORTED_IDS: Final = 5
# The analyst name and version are written into a triage reason that reaches OpenCTI. The model
# validates them already; this re-check holds even for a note built without validation.
_SAFE_TOKEN: Final = re.compile(SAFE_TOKEN_PATTERN)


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
    _check_analyst_tokens(note)
    note = _sanitised(note)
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


def _check_analyst_tokens(note: AnalysisNote) -> None:
    for token in (note.analyst.name, note.analyst.version):
        if not (isinstance(token, str) and _SAFE_TOKEN.fullmatch(token)):
            raise NoteRejectedError(
                "analyst_identity_unsafe", "analyst name or version is not a safe token"
            )


def _max_length(model: type[BaseModel], field: str) -> int:
    """The ``max_length`` the shared model declares for ``field`` (one source for the bound)."""
    bounds = [getattr(m, "max_length", None) for m in model.model_fields[field].metadata]
    return next(b for b in bounds if isinstance(b, int))


_SUMMARY_MAX: Final = _max_length(AnalysisNote, "summary")
_STATEMENT_MAX: Final = _max_length(Claim, "statement")
_PURPOSE_MAX: Final = _max_length(HuntQuery, "purpose")


def _sanitised(note: AnalysisNote) -> AnalysisNote:
    """``note`` with inert model text, re-validated whole (it may have been built unchecked)."""
    data: dict[str, Any] = dump(note)
    data["summary"] = sanitise_text(note.summary, max_length=_SUMMARY_MAX)
    for claim in data["claims"]:
        claim["statement"] = sanitise_text(claim["statement"], max_length=_STATEMENT_MAX)
    for hunt in data.get("hunt_queries") or ():
        hunt["purpose"] = sanitise_text(hunt["purpose"], max_length=_PURPOSE_MAX)
    try:
        return AnalysisNote.model_validate(data)
    except ValidationError:
        raise NoteRejectedError("note_invalid", "note does not validate") from None


def _check_note(bundle: IncidentBundle, note: AnalysisNote) -> None:
    if note.incident_ref != bundle.id:
        raise NoteRejectedError(
            "analysis_incident_mismatch",
            f"note {note.id} is for {note.incident_ref}, not {bundle.id}",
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
