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
    [
        "entra-signin",
        "windows-security",
        "sysmon",
        "macos-eslogger",
        "web-proxy",
        "pgaudit",
        "m365-audit",
        "workflow-audit",
        "azure-activity",
    ],
)
def test_built_envelope_is_a_raw_record(raw_record: Draft202012Validator, source_type: str) -> None:
    event = envelope.build(
        simulation_id="TEST-SIM",
        sequence=7,
        source_type=source_type,
        time=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        data={"k": "v"},
    )
    assert [e.message for e in raw_record.iter_errors(event)] == []
    assert event["sentinelsourcetype"] == source_type
    assert envelope.CloudEvent.model_validate(event).time.endswith("Z")


def _event(source_type: str) -> dict[str, object]:
    return envelope.build(
        simulation_id="TEST-SIM",
        sequence=7,
        source_type=source_type,
        time=datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        data={"k": "v"},
    )


def test_source_type_is_at_most_64_bytes(raw_record: Draft202012Validator) -> None:
    """The schema caps SourceType at 64 bytes (it is echoed in routing keys and dead-letter
    reasons); the emitter's own model agrees, so it never emits a key the pipeline refuses."""
    assert envelope.SOURCE_TYPE_MAX_LEN == 64
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))["$defs"]["SourceType"]
    assert schema["maxLength"] == envelope.SOURCE_TYPE_MAX_LEN
    assert schema["pattern"] == envelope.SOURCE_TYPE_PATTERN
    longest = _event("a" * 64)
    assert [e.message for e in raw_record.iter_errors(longest)] == []
    envelope.CloudEvent.model_validate(longest)
    for too_long in ("a" * 65, "a-" * 100_000 + "a"):
        event = _event(too_long)
        assert list(raw_record.iter_errors(event)), "the schema refuses it"
        with pytest.raises(ValueError, match="sentinelsourcetype"):
            envelope.CloudEvent.model_validate(event)


def test_routing_key_is_raw_dot_the_bounded_source_type() -> None:
    assert envelope.routing_key(_event("windows-security")) == "raw.windows-security"
    assert envelope.routing_key(_event("a" * 64)) == "raw." + "a" * 64
    # The key comes from the validated sentinelsourcetype, never from the free `type` segment.
    event = _event("sysmon")
    event["type"] = f"{envelope.TYPE_PREFIX}.{'b' * 300}.{envelope.TYPE_VERSION}"
    assert envelope.routing_key(event) == "raw.sysmon"
    for bad in ("a" * 65, "Sysmon", "raw.#", ""):
        with pytest.raises(ValueError, match="source type"):
            envelope.routing_key(_event(bad))


def test_model_refuses_a_type_that_does_not_name_the_source_type(
    raw_record: Draft202012Validator,
) -> None:
    """Contract F5: the `type` segment is a bounded source type equal to `sentinelsourcetype`."""
    mismatched = _event("sysmon")
    mismatched["type"] = f"{envelope.TYPE_PREFIX}.windows-security.{envelope.TYPE_VERSION}"
    with pytest.raises(ValueError, match="does not name its sentinelsourcetype"):
        envelope.CloudEvent.model_validate(mismatched)
    unbounded = _event("sysmon")
    unbounded["type"] = f"{envelope.TYPE_PREFIX}.{'b' * 65}.{envelope.TYPE_VERSION}"
    assert list(raw_record.iter_errors(unbounded)), "the schema refuses it"
    with pytest.raises(ValueError, match="type"):
        envelope.CloudEvent.model_validate(unbounded)
