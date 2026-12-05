from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from sentinel_analysis.analysts.output import OUTPUT_SCHEMA, build_note, parse_output
from sentinel_analysis.guardrails import NoteRejectedError
from sentinel_udm import IncidentBundle
from sentinel_udm.ids import analysis_id

NOW = datetime(2026, 12, 4, 7, 0, tzinfo=UTC)


def _output(bundle: IncidentBundle, **overrides: Any) -> dict[str, Any]:
    return {
        "summary": "Encoded PowerShell preceded the LSASS dump.",
        "claims": [
            {
                "statement": "It started in Outlook.",
                "evidence_refs": [bundle.events[0].uid],
                "confidence": 0.7,
            }
        ],
        "severity_proposal_id": 5,
        "technique_proposals": ["T1550.002", "T1550.002"],
        "hunt_queries": [
            {
                "purpose": "Other hosts",
                "language": "sigma",
                "query": "selection: x",
                "expected_technique": None,
            }
        ],
        "injection_observed": False,
        **overrides,
    }


def test_schema_is_closed() -> None:
    assert OUTPUT_SCHEMA["additionalProperties"] is False
    assert set(OUTPUT_SCHEMA["required"]) == set(OUTPUT_SCHEMA["properties"])


@pytest.mark.parametrize(
    "text",
    ["not json", "[]", json.dumps({"summary": "x"}), json.dumps({"summary": "", "claims": []})],
)
def test_invalid_output_is_rejected_without_echo(text: str) -> None:
    with pytest.raises(NoteRejectedError) as caught:
        parse_output(text)
    assert caught.value.code == "output_invalid"
    assert text not in str(caught.value)


def test_note_keeps_only_allowed_proposals(bundle: IncidentBundle) -> None:
    output = parse_output(json.dumps(_output(bundle)))
    note = build_note(
        bundle,
        output,
        name="hypothesis",
        version="0.1.0",
        model="fake",
        may_propose=("techniques",),
        now=NOW,
    )
    assert note.severity_proposal_id is None
    assert note.hunt_queries is None
    assert note.technique_proposals == ("T1550.002",)
    assert note.id == analysis_id(bundle.id, "hypothesis", 0)
    assert note.analyst.kind == "agent"
    assert note.analyst.model == "fake"
    assert note.created_at == "2026-12-04T07:00:00Z"


def test_all_proposals_when_allowed(bundle: IncidentBundle) -> None:
    output = parse_output(json.dumps(_output(bundle)))
    note = build_note(
        bundle,
        output,
        name="hypothesis",
        version="0.1.0",
        model="fake",
        may_propose=("severity", "techniques", "hunt_queries"),
        now=NOW,
    )
    assert note.severity_proposal_id == 5
    assert note.hunt_queries is not None
    assert "expected_technique" not in note.hunt_queries[0].model_dump(exclude_unset=True)


def test_bad_technique_id_rejects_the_note(bundle: IncidentBundle) -> None:
    output = parse_output(json.dumps(_output(bundle, technique_proposals=["drop table"])))
    with pytest.raises(NoteRejectedError, match="note_invalid"):
        build_note(
            bundle,
            output,
            name="hypothesis",
            version="0.1.0",
            model="fake",
            may_propose=("techniques",),
            now=NOW,
        )
