"""The Pydantic mirror must accept every valid UDM file and emit only schema-valid JSON.

``udm.schema.json`` is the source of truth. These tests parse every example and every line of
every scenario, re-dump it, and validate the dump against the schema. Structural parity tests
catch a field or enum value that one side has and the other does not.
"""

from __future__ import annotations

import json
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from conftest import EXAMPLES_DIR, SCENARIOS_DIR, SCHEMA_PATH, load_json
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel, ValidationError

from sentinel_cti import udm
from sentinel_cti.integrity import check_wire
from sentinel_cti.udm import (
    MODEL_BY_PREFIX,
    UDM_VERSION,
    ExpectedIncident,
    Incident,
    Scenario,
    ScenarioFiles,
    Severity,
)

# ------------------------------------------------------------------------------------ helpers


@cache
def _schema() -> dict[str, Any]:
    return load_json(SCHEMA_PATH)


@cache
def _validator(type_name: str) -> Draft202012Validator:
    """Validate against ``#/$defs/<type_name>`` inside the full bundle so ``$ref``s resolve."""
    bundle = {**_schema(), "$ref": f"#/$defs/{type_name}"}
    Draft202012Validator.check_schema(bundle)
    return Draft202012Validator(bundle, format_checker=FormatChecker())


def _schema_errors(type_name: str, instance: object) -> list[str]:
    return [
        f"{'/'.join(str(p) for p in e.absolute_path)}: {e.message}"
        for e in _validator(type_name).iter_errors(instance)
    ]


def _model_for(raw: dict[str, Any]) -> type[BaseModel]:
    prefix = str(raw["id"]).split("--", 1)[0]
    return MODEL_BY_PREFIX[prefix]


def _dump(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(mode="json", exclude_none=True)


def _scenario_records() -> list[tuple[str, dict[str, Any]]]:
    records: list[tuple[str, dict[str, Any]]] = []
    for path in sorted(SCENARIOS_DIR.glob("*/*.ndjson")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip():
                rel = path.relative_to(SCENARIOS_DIR)
                records.append((f"{rel}:{lineno}", json.loads(line)))
    records += [
        (str(p.relative_to(SCENARIOS_DIR)), load_json(p))
        for p in sorted(SCENARIOS_DIR.glob("*/scenario.json"))
    ]
    return records


EXAMPLE_FILES = sorted(EXAMPLES_DIR.glob("*.json"))
SCENARIO_RECORDS = _scenario_records()


def _assert_round_trips(raw: dict[str, Any]) -> BaseModel:
    model_type = _model_for(raw)
    model = model_type.model_validate(raw)
    dumped = _dump(model)
    assert _schema_errors(model_type.__name__, dumped) == []
    assert model_type.model_validate(dumped) == model
    return model


# ------------------------------------------------------------------- valid data parses + dumps


def test_examples_and_scenarios_are_present() -> None:
    names = {p.stem for p in EXAMPLE_FILES}
    assert {"entity", "event", "finding", "incident", "indicator", "log-event"} <= names
    assert {"analysis-note", "scenario"} <= names
    assert any(label.endswith("scenario.json") for label, _ in SCENARIO_RECORDS)


@pytest.mark.parametrize("path", EXAMPLE_FILES, ids=lambda p: p.name)
def test_example_parses_and_redump_validates(path: Path) -> None:
    raw = load_json(path)
    assert _schema_errors(_model_for(raw).__name__, raw) == [], "example itself is invalid"
    _assert_round_trips(raw)


@pytest.mark.parametrize(
    "raw", [r for _, r in SCENARIO_RECORDS], ids=[label for label, _ in SCENARIO_RECORDS]
)
def test_scenario_record_parses_and_redump_validates(raw: dict[str, Any]) -> None:
    _assert_round_trips(raw)


def test_example_incident_passes_check_wire(incident: Incident) -> None:
    assert check_wire(incident) == []


def test_example_incident_keeps_low_severity_members(incident: Incident) -> None:
    """Low-severity steps of a critical chain are carried, not filtered."""
    member_severities = {e.triage.severity for e in incident.events if e.triage}
    assert Severity.LOW in member_severities
    assert incident.severity is Severity.CRITICAL


def test_timestamps_are_utc_and_dump_with_z(incident: Incident) -> None:
    assert incident.first_seen.utcoffset() is not None
    assert _dump(incident)["first_seen"] == "2026-11-20T09:12:03Z"


def test_format_checker_really_checks_date_time() -> None:
    """Without rfc3339-validator, FormatChecker silently skips date-time. Prove it does not."""
    assert _schema_errors("Timestamp", "2026-13-40T99:00:00Z") != []
    assert _schema_errors("Timestamp", "2026-11-20T09:12:03Z") == []


def test_udm_version_constant_matches_schema() -> None:
    assert _schema()["$defs"]["UdmVersion"] == {"const": UDM_VERSION}


# ------------------------------------------------------------------------------- rejections


def test_unknown_field_is_rejected(incident_raw: dict[str, Any]) -> None:
    incident_raw["surprise"] = True
    with pytest.raises(ValidationError, match="extra"):
        Incident.model_validate(incident_raw)


def test_nested_unknown_field_is_rejected(incident_raw: dict[str, Any]) -> None:
    incident_raw["events"][0]["triage"]["score"] = 99
    with pytest.raises(ValidationError):
        Incident.model_validate(incident_raw)


def test_models_are_frozen(incident: Incident) -> None:
    with pytest.raises(ValidationError):
        incident.severity = Severity.LOW  # type: ignore[misc]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", "evt--61353a6a-ee30-5717-8af6-1d1bc7bc7e72"),  # wrong prefix
        ("id", "inc--61353A6A-EE30-5717-8AF6-1D1BC7BC7E72"),  # upper-case hex
        ("udm_version", "2"),
        ("origin", "staging"),
        ("severity", "urgent"),
        ("triage_reasons", []),
        ("techniques", []),
        ("findings", []),
        ("events", []),
        ("first_seen", "2026-11-20T09:12:03+00:00"),  # schema wants a literal Z
        ("first_seen", "2026-11-20T10:12:03+01:00"),
        ("first_seen", "2026-11-20T09:12:03"),  # naive
        ("tlp", "TLP:WHITE"),
    ],
)
def test_invalid_incident_field_is_rejected(
    incident_raw: dict[str, Any], field: str, value: object
) -> None:
    incident_raw[field] = value
    with pytest.raises(ValidationError):
        Incident.model_validate(incident_raw)
    # The schema agrees with the model on every one of these.
    assert _schema_errors("Incident", incident_raw) != []


def test_below_high_parses_as_incident_but_not_as_wire_incident(
    incident_raw: dict[str, Any],
) -> None:
    incident_raw["severity"] = "medium"
    Incident.model_validate(incident_raw)
    assert _schema_errors("Incident", incident_raw) == []
    assert _schema_errors("WireIncident", incident_raw) != []


def test_claim_evidence_must_be_an_evidence_type(incident_raw: dict[str, Any]) -> None:
    incident_raw["analysis"][0]["claims"][0]["evidence_refs"] = [incident_raw["id"]]
    with pytest.raises(ValidationError):
        Incident.model_validate(incident_raw)


def test_expected_incident_needs_event_or_log_refs() -> None:
    base: dict[str, Any] = {"label": "x", "min_severity": "high", "techniques": ["T1003.001"]}
    with pytest.raises(ValidationError, match="event_refs or log_refs"):
        ExpectedIncident.model_validate(base)
    ExpectedIncident.model_validate({**base, "log_refs": []})


def test_expected_incident_min_severity_must_be_forwardable() -> None:
    with pytest.raises(ValidationError, match="high or critical"):
        ExpectedIncident.model_validate(
            {"label": "x", "min_severity": "medium", "techniques": ["T1003.001"], "event_refs": []}
        )


def test_scenario_files_need_logs_or_events() -> None:
    with pytest.raises(ValidationError, match="logs or events"):
        ScenarioFiles.model_validate({"entities": "entities.ndjson"})


def test_scenario_origin_must_be_synthetic() -> None:
    raw = load_json(EXAMPLES_DIR / "scenario.json")
    raw["origin"] = "production"
    with pytest.raises(ValidationError):
        Scenario.model_validate(raw)


# ------------------------------------------------------------------------------- severity


def test_severity_rank_is_total_and_ordered() -> None:
    order = ["informational", "low", "medium", "high", "critical"]
    assert [s.value for s in sorted(Severity, key=lambda s: s.rank)] == order
    assert [Severity(v).rank for v in order] == [0, 1, 2, 3, 4]


def test_severity_comparisons_are_explicit() -> None:
    assert Severity.CRITICAL.at_least(Severity.HIGH)
    assert Severity.HIGH.at_least(Severity.HIGH)
    assert not Severity.MEDIUM.at_least(Severity.HIGH)
    assert [s for s in Severity if s.is_forwardable] == [Severity.HIGH, Severity.CRITICAL]


# ----------------------------------------------------------------- structural schema parity

# Every object-shaped $def (and nested inline object) and the model that mirrors it.
OBJECT_MODELS: dict[str, type[BaseModel]] = {
    "Producer": udm.Producer,
    "Entity": udm.Entity,
    "EntityLink": udm.EntityLink,
    "LogEvent": udm.LogEvent,
    "LogEvent.source": udm.LogSource,
    "Event": udm.Event,
    "Event.triage": udm.Triage,
    "FingerprintRef": udm.FingerprintRef,
    "Finding": udm.Finding,
    "TechniqueStep": udm.TechniqueStep,
    "Indicator": udm.Indicator,
    "Claim": udm.Claim,
    "HuntQuery": udm.HuntQuery,
    "AnalysisNote": udm.AnalysisNote,
    "AnalysisNote.analyst": udm.Analyst,
    "Incident": udm.Incident,
    "ExpectedIncident": udm.ExpectedIncident,
    "Scenario": udm.Scenario,
    "Scenario.files": udm.ScenarioFiles,
}

ENUMS: dict[str, type[StrEnum]] = {
    "Severity": udm.Severity,
    "Origin": udm.Origin,
    "Tlp": udm.Tlp,
    "EntityType": udm.EntityType,
    "EntityRole": udm.EntityRole,
    "Criticality": udm.Criticality,
    "EventCategory": udm.EventCategory,
    "LogEvent.format": udm.LogFormat,
    "Event.outcome": udm.Outcome,
    "FingerprintRef.layer": udm.FingerprintLayer,
    "AnalysisNote.analyst.kind": udm.AnalystKind,
    "HuntQuery.language": udm.HuntLanguage,
    "Scenario.kind": udm.ScenarioKind,
}


def _def(path: str) -> dict[str, Any]:
    head, *rest = path.split(".")
    node: dict[str, Any] = _schema()["$defs"][head]
    for part in rest:
        node = node["properties"][part]
    return node


def test_every_object_def_has_a_model() -> None:
    object_defs = {name for name, d in _schema()["$defs"].items() if d.get("type") == "object"}
    assert object_defs == {k for k in OBJECT_MODELS if "." not in k}


@pytest.mark.parametrize("path", OBJECT_MODELS, ids=str)
def test_model_fields_match_schema(path: str) -> None:
    schema_def = _def(path)
    model = OBJECT_MODELS[path]
    assert schema_def["additionalProperties"] is False
    assert set(model.model_fields) == set(schema_def["properties"])
    required = {n for n, f in model.model_fields.items() if f.is_required()}
    assert required == set(schema_def.get("required", []))


@pytest.mark.parametrize("path", ENUMS, ids=str)
def test_enum_values_match_schema(path: str) -> None:
    assert [m.value for m in ENUMS[path]] == _def(path)["enum"]


def test_every_id_def_has_a_prefix_model() -> None:
    id_defs = {
        d["pattern"][1:4]
        for name, d in _schema()["$defs"].items()
        if name.endswith("Id") and name != "TechniqueId"
    }
    assert id_defs == set(MODEL_BY_PREFIX)
