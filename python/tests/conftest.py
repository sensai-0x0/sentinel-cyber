"""Shared paths and fixtures. The example and scenario files are hostile data: parse, never run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sentinel_cti.udm import Incident

REPO = Path(__file__).resolve().parents[2]
UDM_DIR = REPO / "schemas" / "udm" / "v1"
SCHEMA_PATH = UDM_DIR / "udm.schema.json"
EXAMPLES_DIR = UDM_DIR / "examples"
SCENARIOS_DIR = REPO / "siem" / "incoming" / "synthetic" / "scenarios"
INCIDENT_EXAMPLE = EXAMPLES_DIR / "incident.json"


def load_json(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


@pytest.fixture
def incident_raw() -> dict[str, Any]:
    """A fresh, mutable copy of the example incident for mutation tests."""
    return load_json(INCIDENT_EXAMPLE)


@pytest.fixture
def incident(incident_raw: dict[str, Any]) -> Incident:
    return Incident.model_validate(incident_raw)
