"""CloudEvents structured mode: parse, build and encode against the examples and the topology."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from sentinel_udm import IncidentBundle, bus, dump
from sentinel_udm.cloudevents import (
    RawEventType,
    build_incident_message,
    encode,
    envelope_problems,
    is_structured_content_type,
    parse_incident_message,
    parse_raw_record,
)

REPO = Path(__file__).resolve().parents[3]
EXAMPLES_DIR = REPO / "schemas" / "udm" / "v2" / "examples"
TOPOLOGY = REPO / "schemas" / "bus-topology.v2.json"


def _example(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))
    return data


def test_content_type_comes_from_topology() -> None:
    topology = json.loads(TOPOLOGY.read_text(encoding="utf-8"))
    assert topology["content_type"] == bus.CONTENT_TYPE
    assert is_structured_content_type(topology["content_type"])


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("application/cloudevents+json; charset=utf-8", True),
        ("application/cloudevents+json", True),
        ("Application/CloudEvents+JSON; charset=UTF-8", True),
        ('application/cloudevents+json; charset="utf-8"', True),
        ("application/cloudevents+json; charset=latin-1", False),
        ("application/cloudevents+json; foo=bar", False),
        ("application/json", False),
        ("application/cloudevents-batch+json", False),
        ("", False),
        (None, False),
    ],
)
def test_structured_content_type(value: str | None, ok: bool) -> None:
    assert is_structured_content_type(value) is ok


def test_build_reproduces_the_example_message() -> None:
    example = _example("incident-message.json")
    bundle = IncidentBundle.model_validate(example["data"])
    message = build_incident_message(
        bundle,
        event_type=example["type"],
        source=example["source"],
        time=example["time"],
        traceparent=example["traceparent"],
    )
    assert dump(message) == example
    assert envelope_problems(message) == ()


def test_encode_round_trips_with_topology_headers() -> None:
    example = _example("incident-message.json")
    message = parse_incident_message(json.dumps(example).encode())
    amqp = encode(message, tracestate="sentinel=1")
    assert amqp.content_type == bus.CONTENT_TYPE
    assert amqp.headers == {
        bus.HEADER_UDM_VERSION: "2",
        bus.HEADER_TRACEPARENT: example["traceparent"],
        bus.HEADER_TRACESTATE: "sentinel=1",
    }
    assert json.loads(amqp.body) == example
    assert parse_incident_message(amqp.body) == message


def test_encode_without_trace_context() -> None:
    raw = _example("raw-record.json")
    del raw["traceparent"]
    amqp = encode(parse_raw_record(json.dumps(raw)))
    assert amqp.headers == {bus.HEADER_UDM_VERSION: "2"}


def _raw_type(segment: str) -> str:
    return f"com.github.sensai-0x0.sentinel.raw.{segment}.v2"


@pytest.mark.parametrize(
    ("segment", "ok"),
    [
        ("a" * 64, True),
        ("a0-b1", True),
        ("a" * 65, False),
        ("a" * 200_000, False),
        ("a--b", False),
        ("-a", False),
        ("a-", False),
    ],
    ids=lambda v: f"{len(v)} bytes" if isinstance(v, str) else str(v),
)
def test_raw_type_segment_is_a_bounded_source_type(
    validate: Callable[[str, Any], list[str]], segment: str, ok: bool
) -> None:
    """Contract review F5: the ``type`` segment is a SourceType, in the schema and the mirror."""
    raw = _example("raw-record.json")
    raw["type"] = _raw_type(segment)
    # The schema checks the segment's form; it cannot compare it with sentinelsourcetype.
    assert (validate("RawRecord", raw) == []) is ok
    adapter: TypeAdapter[str] = TypeAdapter(RawEventType)
    if ok:
        adapter.validate_python(raw["type"])
    else:
        with pytest.raises(ValidationError):
            adapter.validate_python(raw["type"])


def test_raw_type_segment_must_name_the_source_type(
    validate: Callable[[str, Any], list[str]],
) -> None:
    """Contract review F5: JSON Schema cannot compare two attributes; the mirror does."""
    raw = _example("raw-record.json")
    assert raw["sentinelsourcetype"] == "sysmon"
    raw["type"] = _raw_type("windows-security")
    assert validate("RawRecord", raw) == [], "the schema alone cannot see it"
    with pytest.raises(ValidationError, match="does not name its sentinelsourcetype"):
        parse_raw_record(json.dumps(raw))
    raw["sentinelsourcetype"] = "windows-security"
    assert dump(parse_raw_record(json.dumps(raw))) == raw


def test_raw_record_round_trips() -> None:
    raw = _example("raw-record.json")
    assert dump(parse_raw_record(json.dumps(raw).encode())) == raw


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("specversion", "0.3"),
        ("type", "com.github.sensai-0x0.sentinel.incident.correlated.v1"),
        ("type", "com.github.sensai-0x0.sentinel.raw.sysmon.v2"),
        ("datacontenttype", "text/plain"),
        ("id", "log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f"),
        ("traceparent", "01-e8a4ec13ac3e50caa4ee85d40968972d-597753e68b4e58ac-01"),
        ("sentinelorigin", "test"),
        ("x_extension", "not allowed by the schema"),
    ],
)
def test_bad_incident_envelope_is_rejected(field: str, value: str) -> None:
    example = _example("incident-message.json")
    example[field] = value
    with pytest.raises(ValidationError):
        parse_incident_message(json.dumps(example))


def test_envelope_problems_are_reported() -> None:
    example = _example("incident-message.json")
    other = "inc--00000000-0000-5000-8000-000000000000"
    example["id"] = other
    example["subject"] = other
    example["sentinelorigin"] = "production"
    problems = envelope_problems(parse_incident_message(json.dumps(example)))
    assert len(problems) == 3
