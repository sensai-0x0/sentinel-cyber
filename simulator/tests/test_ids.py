"""The emitter's IDs equal the reference generator's (scripts/synthetic/udm_ids.py)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from emitter import ids

REFERENCE = Path(__file__).resolve().parents[2] / "scripts" / "synthetic" / "udm_ids.py"


@pytest.fixture(scope="module")
def reference() -> ModuleType:
    spec = importlib.util.spec_from_file_location("reference_udm_ids", REFERENCE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_same_namespace(reference: ModuleType) -> None:
    assert ids.NAMESPACE == reference.NAMESPACE


@pytest.mark.parametrize(
    ("entity_type", "key"),
    [
        ("host", " WS01.Corp.Example "),
        ("user", "CORP\\Alice"),
        ("email_address", "Alice@corp.example"),
        ("ip", "192.0.2.10"),
        ("process", "C:\\Windows\\System32\\cmd.exe"),
        ("file", "C:\\Users\\Alice\\Doc.TXT"),
        ("url", " HTTPS://Portal.Corp.Example/Login "),
        ("domain", "Corp.Example"),
    ],
)
def test_entity_ids_agree(reference: ModuleType, entity_type: str, key: str) -> None:
    assert ids.normalise_key(entity_type, key) == reference.normalise_key(entity_type, key)
    assert ids.entity_id(entity_type, key) == reference.entity_id(entity_type, key)


def test_log_event_scenario_and_trace_ids_agree(reference: ModuleType) -> None:
    log = ids.log_id("sysmon-2026.12.04", "doc-1")
    assert log == reference.log_id("sysmon-2026.12.04", "doc-1")
    assert ids.event_id_from_log(log) == reference.event_id_from_log(log)
    assert ids.scenario_id("example") == reference.scenario_id("example")
    assert ids.trace_id("t") == reference.trace_id("t")
    assert ids.span_id("s") == reference.span_id("s")
