"""Model-level rules: strict scalars, timestamps, origin labels, ATT&CK and ATLAS identifiers."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from sentinel_udm import AnalysisNote, DetectionFinding, Indicator, dump
from sentinel_udm.model import Scenario, TechniqueStep
from sentinel_udm.ocsf import Attack, Event, Mitigation, SubTechnique, Tactic, Technique
from sentinel_udm.primitives import TacticId, TechniqueId, parse_timestamp

REPO = Path(__file__).resolve().parents[3]
EXAMPLES_DIR = REPO / "schemas" / "udm" / "v2" / "examples"
EVENT: TypeAdapter[Event] = TypeAdapter(Event)


def _example(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))
    return data


# ----------------------------------------------------------------------------- strict scalars


@pytest.mark.parametrize("value", [True, "1", 1.0, None], ids=repr)
def test_severity_id_is_strict(value: object) -> None:
    event = _example("event-smb.json")
    event["severity_id"] = value
    with pytest.raises(ValidationError):
        EVENT.validate_python(event)
    with pytest.raises(ValidationError):
        EVENT.validate_json(json.dumps(event))


@pytest.mark.parametrize("value", [4006.0, True, "4006", 9999], ids=repr)
def test_class_uid_is_strict(value: object) -> None:
    event = _example("event-smb.json")
    event["class_uid"] = value
    with pytest.raises(ValidationError):
        EVENT.validate_json(json.dumps(event))


@pytest.mark.parametrize("value", [-1, 1.5, "1795167252000", True], ids=repr)
def test_epoch_millis_is_strict(value: object) -> None:
    event = _example("event-smb.json")
    event["time"] = value
    with pytest.raises(ValidationError):
        EVENT.validate_python(event)


def test_bool_is_strict() -> None:
    event = _example("event-authentication.json")
    event["is_remote"] = "true"
    with pytest.raises(ValidationError):
        EVENT.validate_python(event)


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-20T09:12:03",  # no zone
        "2026-11-20T09:12:03+00:00",  # not Z
        "2026-11-20 09:12:03Z",  # space separator
        "2026-13-20T09:12:03Z",  # month 13
        "2026-02-30T09:12:03Z",  # Feb 30
        "2026-11-20T09:12:03Z\n",  # trailing newline
        "2026-11-20T09:12Z",  # no seconds
    ],
)
def test_bad_timestamps_are_rejected(value: str) -> None:
    note = _example("analysis-note.json")
    note["created_at"] = value
    with pytest.raises(ValidationError):
        AnalysisNote.model_validate(note)


def test_fractional_timestamp_round_trips_byte_for_byte() -> None:
    note = _example("analysis-note.json")
    note["created_at"] = "2026-11-20T09:36:00.120Z"
    assert dump(AnalysisNote.model_validate(note))["created_at"] == "2026-11-20T09:36:00.120Z"
    assert parse_timestamp("2026-11-20T09:36:00.120Z").microsecond == 120_000


@pytest.mark.parametrize(
    "labels",
    [
        [],
        ["c2"],
        ["origin:synthetic", "origin:production"],
        ["origin:synthetic", "origin:synthetic"],
    ],
)
def test_exactly_one_origin_label(labels: list[str]) -> None:
    indicator = _example("stix-indicator.json")
    indicator["labels"] = labels
    with pytest.raises(ValidationError):
        Indicator.model_validate(indicator)


def test_agent_analyst_must_name_its_model() -> None:
    note = _example("analysis-note.json")
    del note["analyst"]["model"]
    with pytest.raises(ValidationError):
        AnalysisNote.model_validate(note)
    note["analyst"]["kind"] = "deterministic"
    AnalysisNote.model_validate(note)


def test_models_are_frozen() -> None:
    note = AnalysisNote.model_validate(_example("analysis-note.json"))
    with pytest.raises(ValidationError):
        note.summary = "changed"  # type: ignore[misc]


# ------------------------------------------------------------------- ATT&CK and ATLAS IDs

TECHNIQUE: TypeAdapter[str] = TypeAdapter(TechniqueId)
TACTIC: TypeAdapter[str] = TypeAdapter(TacticId)


@pytest.mark.parametrize("value", ["T1003", "T1003.001", "AML.T0051", "AML.T0051.001"])
def test_technique_ids_accept_attack_and_atlas(value: str) -> None:
    assert TECHNIQUE.validate_python(value) == value


@pytest.mark.parametrize("value", ["TA0006", "AML.TA0005"])
def test_tactic_ids_accept_attack_and_atlas(value: str) -> None:
    assert TACTIC.validate_python(value) == value
    assert Tactic.model_validate({"uid": value}).uid == value


@pytest.mark.parametrize(
    "value",
    [
        "AML.T51",
        "aml.T0051",
        "XAML.T0051",
        "AML.T0051.1",
        "AML.T0051\n",
        "T1003.01",
        "AMLT0051",
        "",
    ],
    ids=repr,
)
def test_malformed_technique_ids_are_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        TECHNIQUE.validate_python(value)
    with pytest.raises(ValidationError):
        TechniqueStep.model_validate(
            {
                "technique": value,
                "first_seen": "2026-11-20T09:12:03Z",
                "last_seen": "2026-11-20T09:12:03Z",
                "finding_refs": ["fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35"],
            }
        )


@pytest.mark.parametrize("value", ["AML.TA5", "aml.TA0005", "XAML.TA0005", "TA05"], ids=repr)
def test_malformed_tactic_ids_are_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        TACTIC.validate_python(value)


def test_ocsf_technique_and_sub_technique_split_atlas_ids() -> None:
    assert Technique.model_validate({"uid": "AML.T0051"}).uid == "AML.T0051"
    assert SubTechnique.model_validate({"uid": "AML.T0051.001"}).uid == "AML.T0051.001"
    with pytest.raises(ValidationError):
        Technique.model_validate({"uid": "AML.T0051.001"})
    with pytest.raises(ValidationError):
        SubTechnique.model_validate({"uid": "AML.T0051"})


@pytest.mark.parametrize("uid", ["M1040", "AML.M0020"])
def test_mitigation_ids(uid: str) -> None:
    assert Mitigation.model_validate({"uid": uid}).uid == uid


@pytest.mark.parametrize("uid", ["M104", "aml.M0020", "XAML.M0020", "AML.T0020"])
def test_malformed_mitigation_ids_are_rejected(uid: str) -> None:
    with pytest.raises(ValidationError):
        Mitigation.model_validate({"uid": uid})


def test_atlas_attack_with_mitigation_round_trips(
    validate: Callable[[str, Any], list[str]],
) -> None:
    raw = {
        "technique": {"uid": "AML.T0051", "name": "LLM Prompt Injection"},
        "sub_technique": {"uid": "AML.T0051.001", "name": "Indirect"},
        "tactic": {"uid": "AML.TA0005", "name": "Execution"},
        "mitigation": {"uid": "AML.M0020", "name": "Generative AI Guardrails", "x_extra": 1},
        "version": "2026.11",
    }
    attack = Attack.model_validate(raw)
    assert attack.technique_id == "AML.T0051.001"
    assert attack.mitigation is not None
    assert dump(attack) == raw
    assert validate("ocsf.Attack", raw) == []


def test_atlas_attack_inside_a_finding_round_trips(
    validate: Callable[[str, Any], list[str]],
) -> None:
    finding = _example("detection-finding.json")
    finding["finding_info"]["attacks"].append(
        {
            "technique": {"uid": "AML.T0051"},
            "mitigation": {"uid": "M1040"},
            "version": "2026.11",
        }
    )
    parsed = DetectionFinding.model_validate(finding)
    assert parsed.techniques == ("T1071.001", "AML.T0051")
    assert dump(parsed) == finding
    assert validate("ocsf.DetectionFinding", finding) == []


def test_scenario_accepts_atlas_version(validate: Callable[[str, Any], list[str]]) -> None:
    scenario = _example("scenario.json")
    scenario["atlas_version"] = "2026.11"
    assert dump(Scenario.model_validate(scenario)) == scenario
    assert validate("Scenario", scenario) == []
