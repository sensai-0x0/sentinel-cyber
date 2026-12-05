"""What an analyst model returns, and how it becomes an :class:`~sentinel_udm.AnalysisNote`.

The model fills :data:`OUTPUT_SCHEMA` (structured outputs). :func:`parse_output` validates the text
against :class:`AnalystOutput` (closed, bounded); :func:`build_note` keeps only the proposals the
analyst's configuration allows (``may_propose``) and stamps the identity, ID and time that code,
not the model, decides. The guardrails (:func:`~sentinel_analysis.guardrails.apply_note`) then
check citations, raise-only severity and append-only membership as for any note.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel_analysis.guardrails import NoteRejectedError
from sentinel_udm import AnalysisNote
from sentinel_udm.ids import analysis_id

if TYPE_CHECKING:
    from collections.abc import Collection

    from sentinel_udm import IncidentBundle

NOTE_SEQ: Final = 0
"""One note per analyst per incident, by design: the ID is stable across redeliveries and across
revisions of the same incident, so a re-analysis upserts (replaces) that analyst's note in OpenCTI
rather than accumulating one per revision."""

_HUNT_LANGUAGES: Final = ["opensearch-dsl", "ppl", "sigma", "ocsf-filter"]

OUTPUT_SCHEMA: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "summary",
        "claims",
        "severity_proposal_id",
        "technique_proposals",
        "hunt_queries",
        "injection_observed",
    ],
    "properties": {
        "summary": {"type": "string"},
        "claims": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["statement", "evidence_refs", "confidence"],
                "properties": {
                    "statement": {"type": "string"},
                    "evidence_refs": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"type": "number"},
                },
            },
        },
        "severity_proposal_id": {"type": ["integer", "null"]},
        "technique_proposals": {"type": "array", "items": {"type": "string"}},
        "hunt_queries": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["purpose", "language", "query", "expected_technique"],
                "properties": {
                    "purpose": {"type": "string"},
                    "language": {"type": "string", "enum": _HUNT_LANGUAGES},
                    "query": {"type": "string"},
                    "expected_technique": {"type": ["string", "null"]},
                },
            },
        },
        "injection_observed": {"type": "boolean"},
    },
}


class _Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class OutputClaim(_Closed):
    statement: Annotated[str, Field(min_length=1, max_length=2000)]
    evidence_refs: Annotated[tuple[str, ...], Field(min_length=1, max_length=100)]
    confidence: Annotated[float, Field(ge=0, le=1)]


class OutputHunt(_Closed):
    purpose: Annotated[str, Field(min_length=1, max_length=1000)]
    language: Literal["opensearch-dsl", "ppl", "sigma", "ocsf-filter"]
    query: Annotated[str, Field(min_length=1, max_length=8000)]
    expected_technique: str | None = None


class AnalystOutput(_Closed):
    summary: Annotated[str, Field(min_length=1, max_length=4000)]
    claims: Annotated[tuple[OutputClaim, ...], Field(max_length=50)]
    severity_proposal_id: int | None = None
    technique_proposals: Annotated[tuple[str, ...], Field(max_length=50)] = ()
    hunt_queries: Annotated[tuple[OutputHunt, ...], Field(max_length=20)] = ()
    injection_observed: bool = False


def parse_output(text: str) -> AnalystOutput:
    """Validate model text. Raises :class:`NoteRejectedError` (``output_invalid``), never echoing
    the text."""
    try:
        return AnalystOutput.model_validate(json.loads(text))
    except (json.JSONDecodeError, ValidationError, TypeError):
        raise NoteRejectedError(
            "output_invalid", "model output is not the analyst schema"
        ) from None


def build_note(
    bundle: IncidentBundle,
    output: AnalystOutput,
    *,
    name: str,
    version: str,
    model: str,
    may_propose: Collection[str],
    now: datetime,
) -> AnalysisNote:
    data: dict[str, Any] = {
        "id": analysis_id(bundle.id, name, NOTE_SEQ),
        "udm_version": "2",
        "incident_ref": bundle.id,
        "analyst": {"kind": "agent", "name": name, "version": version, "model": model},
        "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": output.summary,
        "claims": [claim.model_dump() for claim in output.claims],
    }
    if "severity" in may_propose and output.severity_proposal_id is not None:
        data["severity_proposal_id"] = output.severity_proposal_id
    if "techniques" in may_propose and output.technique_proposals:
        data["technique_proposals"] = list(dict.fromkeys(output.technique_proposals))
    if "hunt_queries" in may_propose and output.hunt_queries:
        data["hunt_queries"] = [
            {k: v for k, v in hunt.model_dump().items() if v is not None}
            for hunt in output.hunt_queries
        ]
    try:
        return AnalysisNote.model_validate(data)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise NoteRejectedError("note_invalid", f"note fails the model at {fields}") from None
