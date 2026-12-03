"""The shared fixture must parse identically on both sides of the wire."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from sentinel_cti import CONTRACT_VERSION, Severity, TriagedAlert

FIXTURE = Path(__file__).parents[2] / "schemas" / "examples" / "triaged-alert.v1.json"


@pytest.fixture
def raw() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(FIXTURE.read_text())
    return data


def test_shared_fixture_parses(raw: dict[str, Any]) -> None:
    alert = TriagedAlert.model_validate(raw)
    assert alert.contract_version == CONTRACT_VERSION
    assert alert.severity is Severity.CRITICAL
    assert alert.fingerprints[0].attack_technique == "T1003.001"
    assert alert.fingerprints[0].opencti_confidence == 92


def test_low_severity_is_rejected(raw: dict[str, Any]) -> None:
    raw["severity"] = "low"
    with pytest.raises(ValidationError):
        TriagedAlert.model_validate(raw)


def test_unknown_fields_are_rejected(raw: dict[str, Any]) -> None:
    raw["surprise"] = True
    with pytest.raises(ValidationError):
        TriagedAlert.model_validate(raw)


def test_triage_reasons_required(raw: dict[str, Any]) -> None:
    raw["triage_reasons"] = []
    with pytest.raises(ValidationError):
        TriagedAlert.model_validate(raw)
