"""``sentinel_udm.ids`` agrees with ``scripts/synthetic/udm_ids.py`` and with the v2 data."""

from __future__ import annotations

import importlib.util
import inspect
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sentinel_udm import ids

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "synthetic" / "udm_ids.py"
EXAMPLES_DIR = REPO / "schemas" / "udm" / "v2" / "examples"
SCENARIO = REPO / "siem" / "incoming" / "synthetic" / "scenarios" / "ws-to-dc-credential-theft"


@pytest.fixture(scope="module")
def script() -> ModuleType:
    """Import the generator helper by path; it is not a package (stdlib only, no side effects)."""
    spec = importlib.util.spec_from_file_location("_udm_ids_script", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ndjson(name: str) -> list[dict[str, Any]]:
    lines = (SCENARIO / name).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _example(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EXAMPLES_DIR / name).read_text(encoding="utf-8"))
    return data


def _public_functions(module: ModuleType) -> set[str]:
    return {
        name
        for name, obj in vars(module).items()
        if inspect.isfunction(obj)
        and not name.startswith("_")
        and obj.__module__ == module.__name__
    }


def test_namespace_matches_script(script: ModuleType) -> None:
    assert ids.NAMESPACE == script.NAMESPACE


def test_same_public_functions_as_script(script: ModuleType) -> None:
    assert _public_functions(ids) == _public_functions(script)


KEYED_INPUTS = [
    ("host", "dc01.corp.example"),
    ("host", "  DC01.Corp.Example "),
    ("user", "CORP\\svc_backup"),
    ("file", "ABCDEF0000000000000000000000000000000000000000000000000000000001"),
    ("ip", " 192.0.2.10 "),
    ("process", "WS042.corp.example|213ad3d6-c61e-5ed7-9aed-060feb16db36"),
    ("url", "HTTPS://www.example/Path"),
    ("email_address", "Alice@Corp.Example"),
    ("registry_key", "HKLM\\Software\\Example"),
    ("service", "dc01.corp.example|PSEXESVC"),
    ("cloud_resource", "arn:aws:s3:::Example-Bucket"),
    ("domain", "C2.Example"),
]


@pytest.mark.parametrize(("kind", "key"), KEYED_INPUTS)
def test_keyed_ids_match_script(script: ModuleType, kind: str, key: str) -> None:
    for name in ("normalise_key", "entity_id", "stix_indicator_id"):
        assert getattr(ids, name)(kind, key) == getattr(script, name)(kind, key), name


OTHER_INPUTS: list[tuple[str, tuple[object, ...]]] = [
    ("log_id", ("logs-sysmon-2026.11.20", "syn-0001")),
    ("log_id", ("logs-zeek", "a/b c")),
    ("event_id_from_log", ("log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f",)),
    ("event_id_native", ("edr", "42")),
    ("finding_id", ("fp-a", 3, ["evt--b", "evt--a", "evt--c"])),
    ("finding_id", ("fp-cred-lsass-dump", 1, [])),
    ("incident_id", ("fnd--c22dfd65-f68c-503f-91d4-4e13bdd30c35",)),
    ("scenario_id", ("some-scenario",)),
    ("analysis_id", ("inc--x", "analyst-agent:hypothesis", 7)),
    ("trace_id", ("ws-to-dc-credential-theft",)),
    ("span_id", ("log--9cc84a62-d936-5e60-9bc5-50e07dc17a2f",)),
]


@pytest.mark.parametrize(("name", "args"), OTHER_INPUTS, ids=lambda v: str(v)[:40])
def test_other_ids_match_script(script: ModuleType, name: str, args: tuple[object, ...]) -> None:
    assert getattr(ids, name)(*args) == getattr(script, name)(*args)


def test_v1_indicator_id_is_gone(script: ModuleType) -> None:
    """N6: UDM v2 intel IDs are STIX (indicator--); the v1 ind-- form is removed on both sides."""
    assert not hasattr(ids, "indicator_id")
    assert not hasattr(script, "indicator_id")


def test_finding_id_ignores_event_order() -> None:
    assert ids.finding_id("fp-a", 1, ["evt--2", "evt--1"]) == ids.finding_id(
        "fp-a", 1, ("evt--1", "evt--2")
    )


def test_trace_and_span_shapes() -> None:
    assert len(ids.trace_id("x")) == 32
    assert len(ids.span_id("x")) == 16


# ------------------------------------------------------------- IDs derive from the data


def test_scenario_raw_records_derive_from_content() -> None:
    scenario = json.loads((SCENARIO / "scenario.json").read_text(encoding="utf-8"))
    for record in _ndjson("raw.ndjson"):
        index, _, document = record["subject"].partition("/")
        assert ids.log_id(index, document) == record["id"]
        expected_trace = f"00-{ids.trace_id(scenario['name'])}-{ids.span_id(record['id'])}-01"
        assert record["traceparent"] == expected_trace


def test_scenario_events_entities_indicators_derive_from_content() -> None:
    for event in _ndjson("events.ndjson"):
        meta = event["metadata"]
        assert ids.event_id_from_log(meta["original_event_uid"]) == meta["uid"]
    for entity in _ndjson("entities.ndjson"):
        assert ids.entity_id(entity["type"], entity["key"]) == entity["id"]
    (indicator,) = _ndjson("indicators.ndjson")
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.50']"
    assert ids.stix_indicator_id("ip", "203.0.113.50") == indicator["id"]


def test_scenario_id() -> None:
    scenario = _example("scenario.json")
    assert ids.scenario_id(scenario["name"]) == scenario["id"]


def test_bundle_ids_derive_from_content() -> None:
    bundle = _example("incident-bundle.json")
    for finding in bundle["findings"]:
        info = finding["finding_info"]
        events = [e["uid"] for e in info["related_events"]]
        expected = ids.finding_id(info["analytic"]["uid"], int(info["analytic"]["version"]), events)
        assert expected == finding["metadata"]["uid"]
    assert ids.incident_id(bundle["findings"][0]["metadata"]["uid"]) == bundle["id"]
    note = bundle["analysis"][0]
    assert ids.analysis_id(bundle["id"], note["analyst"]["name"], 1) == note["id"]
    for entity in bundle["entities"]:
        assert ids.entity_id(entity["type"], entity["key"]) == entity["id"]
