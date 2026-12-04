"""The Python known-threat enum equals the catalogue, as the Rust enum does."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from sentinel_udm.threats import CATALOGUE, KnownThreat, SeverityFloor

THREATS_DIR = Path(__file__).resolve().parents[3] / "schemas" / "threats"
CATALOGUE_PATH = THREATS_DIR / "known-threats.v1.json"
SCHEMA_PATH = THREATS_DIR / "known-threats.v1.schema.json"


@pytest.fixture(scope="module")
def catalogue() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(CATALOGUE_PATH.read_text(encoding="utf-8"))
    return data


def _upper_snake(variant: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", variant).upper()


def test_catalogue_matches_its_schema(catalogue: dict[str, Any]) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    assert [e.message for e in validator.iter_errors(catalogue)] == []
    # Closed: a key neither mirror knows fails, at the top and inside an entry.
    for extra in (
        {**catalogue, "extra": 1},
        {**catalogue, "threats": [{**catalogue["threats"][0], "x": 1}]},
    ):
        assert not validator.is_valid(extra)
    # No stub may set a Critical floor on its own (detection-engineering.md).
    critical = {**catalogue, "threats": [{**catalogue["threats"][0], "severity_floor": "critical"}]}
    assert not validator.is_valid(critical)


def test_header(catalogue: dict[str, Any]) -> None:
    assert catalogue["version"] == 1
    assert catalogue["attack_version"] == "20.1"
    assert catalogue["ocsf_version"] == "1.10.0"
    assert catalogue["severity_floors"] == [f.value for f in SeverityFloor]


def test_enum_equals_catalogue_in_order(catalogue: dict[str, Any]) -> None:
    entries = catalogue["threats"]
    assert [t.value for t in KnownThreat] == [e["id"] for e in entries]
    assert list(CATALOGUE) == list(KnownThreat)
    for threat, entry in zip(KnownThreat, entries, strict=True):
        info = threat.info
        assert threat.name == _upper_snake(entry["variant"])
        assert info.title == entry["title"]
        assert info.severity_floor == entry["severity_floor"]
        assert info.class_uid == entry["ocsf"]["class_uid"]
        assert list(info.activity_ids) == entry["ocsf"]["activity_ids"]
        assert [(a.technique, a.tactic) for a in info.attack] == [
            (a["technique"], a["tactic"]) for a in entry["attack"]
        ]
        assert [(s.source_type, s.event_code) for s in info.sources] == [
            (s["source_type"], s["event_code"]) for s in entry["sources"]
        ]
        assert info.rust_normaliser is entry["rust_normaliser"]
        assert info.stub == entry["stub"]


def test_ids_resolve_and_unknown_ids_raise() -> None:
    assert KnownThreat("fp-cred-lsass-memory-access") is KnownThreat.LSASS_MEMORY_ACCESS
    with pytest.raises(ValueError, match="fp-made-up"):
        KnownThreat("fp-made-up")


def test_techniques_are_distinct_and_ordered() -> None:
    info = KnownThreat.SUSPICIOUS_SERVICE_INSTALL.info
    assert info.techniques == ("T1543.003", "T1569.002")


def test_severity_ids() -> None:
    assert [f.ocsf_severity_id for f in SeverityFloor] == [1, 2, 3, 4, 5]


def test_catalogue_is_read_only() -> None:
    with pytest.raises(TypeError):
        CATALOGUE[KnownThreat.TOOL_DOWNLOAD] = CATALOGUE[KnownThreat.LSASS_MEMORY_ACCESS]  # type: ignore[index]
