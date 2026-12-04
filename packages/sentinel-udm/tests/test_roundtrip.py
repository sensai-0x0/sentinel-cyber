"""Every v2 example and scenario file round-trips losslessly and validates against the schema."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from sentinel_udm import dump
from sentinel_udm.dispatch import UnknownTypeError, classify, parse

REPO = Path(__file__).resolve().parents[3]
EXAMPLES_DIR = REPO / "schemas" / "udm" / "v2" / "examples"
SCENARIOS_DIR = REPO / "siem" / "incoming" / "synthetic" / "scenarios"
EXAMPLES = sorted(EXAMPLES_DIR.glob("*.json"))
SCENARIO_DIRS = sorted(p for p in SCENARIOS_DIR.iterdir() if p.is_dir())

EXPECTED_TYPES = {
    "analysis-note.json": "AnalysisNote",
    "detection-finding.json": "ocsf.DetectionFinding",
    "entity.json": "Entity",
    "event-api-activity.json": "ocsf.Event",
    "event-authentication-entra.json": "ocsf.Event",
    "event-authentication.json": "ocsf.Event",
    "event-datastore.json": "ocsf.Event",
    "event-dns.json": "ocsf.Event",
    "event-file-create.json": "ocsf.Event",
    "event-file-hosting.json": "ocsf.Event",
    "event-http.json": "ocsf.Event",
    "event-network-open.json": "ocsf.Event",
    "event-process-launch.json": "ocsf.Event",
    "event-process-open.json": "ocsf.Event",
    "event-smb.json": "ocsf.Event",
    "event-windows-service.json": "ocsf.Event",
    "incident-bundle.json": "IncidentBundle",
    "incident-finding.json": "ocsf.IncidentFinding",
    "incident-message.json": "IncidentMessage",
    "raw-record.json": "RawRecord",
    "scenario.json": "Scenario",
    "stix-indicator.json": "stix.Indicator",
}

SCENARIO_FILES = {
    "raw.ndjson": "RawRecord",
    "events.ndjson": "ocsf.Event",
    "entities.ndjson": "Entity",
    "indicators.ndjson": "stix.Indicator",
}


def _ndjson(path: Path) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _scenario_records() -> list[tuple[str, int, dict[str, Any]]]:
    records: list[tuple[str, int, dict[str, Any]]] = []
    for directory in SCENARIO_DIRS:
        for name in SCENARIO_FILES:
            path = directory / name
            if path.exists():
                records += [(f"{directory.name}/{name}", i, r) for i, r in enumerate(_ndjson(path))]
        records.append(
            (
                f"{directory.name}/scenario.json",
                0,
                json.loads((directory / "scenario.json").read_text(encoding="utf-8")),
            )
        )
    return records


SCENARIO_RECORDS = _scenario_records()


def _round_trip(
    obj: dict[str, Any], validate: Callable[[str, Any], list[str]]
) -> tuple[str, BaseModel]:
    original = copy.deepcopy(obj)
    name = classify(obj)
    model = parse(obj)
    assert obj == original, "parsing must not mutate its input"
    out = dump(model)
    assert out == original, f"{name} round trip is lossy"
    assert validate(name, out) == []
    # The JSON path agrees with the Python path.
    from_json = type(model).model_validate_json(json.dumps(original))
    assert dump(from_json) == original
    return name, model


def test_every_example_is_covered() -> None:
    assert sorted(p.name for p in EXAMPLES) == sorted(EXPECTED_TYPES)


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_example_round_trips_and_validates(
    path: Path, validate: Callable[[str, Any], list[str]]
) -> None:
    obj = json.loads(path.read_text(encoding="utf-8"))
    assert validate(EXPECTED_TYPES[path.name], obj) == [], "example must be schema-valid"
    name, _ = _round_trip(obj, validate)
    assert name == EXPECTED_TYPES[path.name]


def test_scenarios_exist() -> None:
    assert SCENARIO_DIRS, "no synthetic scenarios found"
    assert len(SCENARIO_RECORDS) > len(SCENARIO_DIRS)


@pytest.mark.parametrize(
    ("source", "index", "obj"), SCENARIO_RECORDS, ids=[f"{s}:{i}" for s, i, _ in SCENARIO_RECORDS]
)
def test_scenario_record_round_trips_and_validates(
    source: str, index: int, obj: dict[str, Any], validate: Callable[[str, Any], list[str]]
) -> None:
    del index
    name, _ = _round_trip(obj, validate)
    expected = SCENARIO_FILES.get(source.rsplit("/", 1)[1], "Scenario")
    assert name == expected


def test_unknown_object_is_not_classified() -> None:
    with pytest.raises(UnknownTypeError):
        classify({"hello": "world"})


@pytest.mark.parametrize(
    "envelope_type",
    [
        "com.github.sensai-0x0.sentinel.alert.thing.v2",
        "com.github.sensai-0x0.sentinel.incident.unknown.v2",
        "com.github.sensai-0x0.sentinel.raw",
        "",
        None,
        42,
    ],
    ids=repr,
)
def test_envelope_of_unknown_type_is_an_error(
    load_json: Callable[[Path], Any], envelope_type: object
) -> None:
    """N5: only raw and incident envelopes exist; anything else is not an IncidentMessage."""
    obj = load_json(EXAMPLES_DIR / "incident-message.json")
    obj["type"] = envelope_type
    with pytest.raises(UnknownTypeError, match="unknown envelope type"):
        classify(obj)
    del obj["type"]
    with pytest.raises(UnknownTypeError, match="unknown envelope type"):
        classify(obj)


@pytest.mark.parametrize(
    "envelope_type",
    [
        "com.github.sensai-0x0.sentinel.incident.correlated.v2",
        "com.github.sensai-0x0.sentinel.incident.analysed.v2",
    ],
)
def test_both_incident_envelope_types_classify(
    load_json: Callable[[Path], Any], envelope_type: str
) -> None:
    obj = load_json(EXAMPLES_DIR / "incident-message.json")
    obj["type"] = envelope_type
    assert classify(obj) == "IncidentMessage"


# --------------------------------------------------------------------- openness (ADR 0006)


def test_unknown_ocsf_attributes_survive(
    load_json: Callable[[Path], Any], validate: Callable[[str, Any], list[str]]
) -> None:
    event = load_json(EXAMPLES_DIR / "event-process-open.json")
    assert "event_code" in event["metadata"], "fixture relies on an unmodelled OCSF attribute"
    event["count"] = 3
    event["device"]["location"] = {"country": "XX"}
    event["process"]["integrity"] = "System"
    _round_trip(event, validate)


def test_unknown_stix_property_survives(
    load_json: Callable[[Path], Any], validate: Callable[[str, Any], list[str]]
) -> None:
    indicator = load_json(EXAMPLES_DIR / "stix-indicator.json")
    indicator["lang"] = "en"
    _round_trip(indicator, validate)


@pytest.mark.parametrize(
    ("example", "path"),
    [
        ("entity.json", ()),
        ("analysis-note.json", ()),
        ("analysis-note.json", ("analyst",)),
        ("analysis-note.json", ("claims", 0)),
        ("incident-bundle.json", ()),
        ("incident-bundle.json", ("chain", 0)),
        ("incident-bundle.json", ("producer",)),
        ("incident-bundle.json", ("indicators", 0, "kill_chain_phases", 0)),
        ("scenario.json", ()),
        ("scenario.json", ("files",)),
        ("scenario.json", ("expected_incidents", 0)),
        ("raw-record.json", ()),
        ("incident-message.json", ()),
    ],
)
def test_sentinel_owned_objects_are_closed(
    load_json: Callable[[Path], Any],
    validate: Callable[[str, Any], list[str]],
    example: str,
    path: tuple[str | int, ...],
) -> None:
    obj = load_json(EXAMPLES_DIR / example)
    target = obj
    for key in path:
        target = target[key]
    target["x_unknown"] = 1
    assert validate(EXPECTED_TYPES[example], obj) != [], "schema must reject it too"
    with pytest.raises(ValidationError):
        parse(obj)
