"""Every envelope the emitter builds is a canonical CloudEvents RawRecord (schemas/udm/v2)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from emitter import envelope

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "udm" / "v2" / "udm.schema.json"


@pytest.fixture(scope="module")
def raw_record() -> Draft202012Validator:
    canonical = json.loads(SCHEMA.read_text(encoding="utf-8"))
    return Draft202012Validator(
        {"$schema": canonical["$schema"], "$ref": "#/$defs/RawRecord", "$defs": canonical["$defs"]}
    )


@pytest.mark.parametrize(
    "source_type",
    ["entra-signin", "windows-security", "sysmon", "macos-eslogger", "web-proxy", "pgaudit",
     "m365-audit", "workflow-audit", "azure-activity"],
)
def test_built_envelope_is_a_raw_record(raw_record: Draft202012Validator, source_type: str) -> None:
    event = envelope.build(
        simulation_id="TEST-SIM",
        sequence=7,
        source_type=source_type,
        time=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        subject="host01.corp.example",
        data={"k": "v"},
    )
    assert [e.message for e in raw_record.iter_errors(event)] == []
    assert event["sentinelsourcetype"] == source_type
    assert envelope.CloudEvent.model_validate(event).time.endswith("Z")
