"""Shared fixtures. Example and scenario files are hostile data: parse them, never run them."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from sentinel_udm import IncidentBundle

REPO = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO / "schemas" / "udm" / "v2" / "udm.schema.json"
EXAMPLES_DIR = REPO / "schemas" / "udm" / "v2" / "examples"
SCENARIOS_DIR = REPO / "siem" / "incoming" / "synthetic" / "scenarios"
TOPOLOGY_PATH = REPO / "schemas" / "bus-topology.v2.json"
PLAN_PATH = REPO / "plans" / "0002-canonical-model-v2-normaliser-and-split.md"
UDM_IDS_SCRIPT = REPO / "scripts" / "synthetic" / "udm_ids.py"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def repo() -> Path:
    return REPO


@pytest.fixture(scope="session")
def schema() -> dict[str, Any]:
    data: dict[str, Any] = _load(SCHEMA_PATH)
    return data


@pytest.fixture(scope="session")
def validate(schema: dict[str, Any]) -> Callable[[str, Any], list[str]]:
    """``validate(def_name, instance)`` → schema error messages (empty when valid)."""
    cache: dict[str, Draft202012Validator] = {}

    def _validate(def_name: str, instance: Any) -> list[str]:
        if def_name not in cache:
            root = {"$ref": f"#/$defs/{def_name}", "$defs": schema["$defs"]}
            cache[def_name] = Draft202012Validator(
                root, format_checker=Draft202012Validator.FORMAT_CHECKER
            )
        return [e.message for e in cache[def_name].iter_errors(instance)]

    return _validate


@pytest.fixture
def bundle_raw() -> dict[str, Any]:
    """A fresh, mutable copy of the reference incident bundle for mutation tests."""
    data: dict[str, Any] = _load(EXAMPLES_DIR / "incident-bundle.json")
    return data


@pytest.fixture
def bundle(bundle_raw: dict[str, Any]) -> IncidentBundle:
    return IncidentBundle.model_validate(bundle_raw)


@pytest.fixture(scope="session")
def load_json() -> Callable[[Path], Any]:
    return _load


@pytest.fixture(scope="session")
def paths() -> dict[str, Path]:
    return {
        "repo": REPO,
        "schema": SCHEMA_PATH,
        "examples": EXAMPLES_DIR,
        "scenarios": SCENARIOS_DIR,
        "topology": TOPOLOGY_PATH,
        "plan": PLAN_PATH,
        "udm_ids": UDM_IDS_SCRIPT,
    }
