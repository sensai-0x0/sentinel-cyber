"""``sentinel_cti.ids`` must agree with ``scripts/synthetic/udm_ids.py`` and with the data."""

from __future__ import annotations

import importlib.util
import json
from types import ModuleType
from typing import Any

import pytest
from conftest import EXAMPLES_DIR, INCIDENT_EXAMPLE, REPO, SCENARIOS_DIR, load_json

from sentinel_cti import ids
from sentinel_cti.udm import EntityType

SCRIPT = REPO / "scripts" / "synthetic" / "udm_ids.py"
SCENARIO = SCENARIOS_DIR / "ws-to-dc-credential-theft"


@pytest.fixture(scope="module")
def script() -> ModuleType:
    """Import the generator helper by path; it is not on ``sys.path`` and is not a package."""
    spec = importlib.util.spec_from_file_location("_udm_ids_script", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ndjson(name: str) -> list[dict[str, Any]]:
    lines = (SCENARIO / name).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_namespace_matches_script(script: ModuleType) -> None:
    assert ids.NAMESPACE == script.NAMESPACE


ENTITY_INPUTS = [
    ("host", "dc01.corp.example"),
    ("host", "  DC01.Corp.Example "),
    ("user", "CORP\\svc_backup"),
    ("file", "ABCDEF0000000000000000000000000000000000000000000000000000000001"),
    ("ip", " 192.0.2.10 "),
    ("process", "WS042.corp.example|4120|2026-11-20T08:40:00Z"),
    ("url", "HTTPS://www.example/Path"),
    ("email_address", "Alice@Corp.Example"),
    ("registry_key", "HKLM\\Software\\Example"),
    ("service", "dc01.corp.example|PSEXESVC"),
    ("cloud_resource", "arn:aws:s3:::Example-Bucket"),
    ("domain", "C2.Example"),
]


@pytest.mark.parametrize(("entity_type", "key"), ENTITY_INPUTS)
def test_entity_and_indicator_ids_match_script(
    script: ModuleType, entity_type: str, key: str
) -> None:
    assert ids.normalise_key(entity_type, key) == script.normalise_key(entity_type, key)
    assert ids.entity_id(entity_type, key) == script.entity_id(entity_type, key)
    assert ids.indicator_id(entity_type, key) == script.indicator_id(entity_type, key)


def test_entity_type_enum_and_plain_string_agree() -> None:
    for member in EntityType:
        assert ids.entity_id(member, "Key") == ids.entity_id(member.value, "Key")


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
]


@pytest.mark.parametrize(("name", "args"), OTHER_INPUTS, ids=lambda v: str(v)[:40])
def test_other_ids_match_script(script: ModuleType, name: str, args: tuple[object, ...]) -> None:
    assert getattr(ids, name)(*args) == getattr(script, name)(*args)


def test_finding_id_ignores_event_order() -> None:
    assert ids.finding_id("fp-a", 1, ["evt--2", "evt--1"]) == ids.finding_id(
        "fp-a", 1, ("evt--1", "evt--2")
    )


def test_entity_example_host_id() -> None:
    entity = load_json(EXAMPLES_DIR / "entity.json")
    assert entity["key"] == "dc01.corp.example"
    assert ids.entity_id("host", "dc01.corp.example") == entity["id"]
    assert entity["id"] == "ent--51c65a49-8eb6-56cb-9cf0-6135919c6ac9"


def test_log_and_event_example_ids() -> None:
    log = load_json(EXAMPLES_DIR / "log-event.json")
    event = load_json(EXAMPLES_DIR / "event.json")
    assert ids.log_id(log["source"]["index"], log["source"]["document_id"]) == log["id"]
    assert ids.event_id_from_log(log["id"]) == event["id"]


def test_scenario_and_indicator_example_ids() -> None:
    scenario = load_json(EXAMPLES_DIR / "scenario.json")
    indicator = load_json(EXAMPLES_DIR / "indicator.json")
    assert ids.scenario_id(scenario["name"]) == scenario["id"]
    assert ids.indicator_id(indicator["observable_type"], indicator["value"]) == indicator["id"]


def test_incident_example_ids_derive_from_content() -> None:
    incident = load_json(INCIDENT_EXAMPLE)
    for finding in incident["findings"]:
        fp = finding["fingerprint"]
        assert ids.finding_id(fp["id"], fp["version"], finding["event_refs"]) == finding["id"]
    seed = incident["findings"][0]["id"]
    assert ids.incident_id(seed) == incident["id"]
    note = incident["analysis"][0]
    assert ids.analysis_id(incident["id"], note["analyst"]["name"], 1) == note["id"]


def test_every_scenario_id_derives_from_content() -> None:
    for entity in _ndjson("entities.ndjson"):
        assert ids.entity_id(entity["type"], entity["key"]) == entity["id"]
    for log in _ndjson("logs.ndjson"):
        assert ids.log_id(log["source"]["index"], log["source"]["document_id"]) == log["id"]
    for event in _ndjson("events.ndjson"):
        assert ids.event_id_from_log(event["source_log"]) == event["id"]
    for indicator in _ndjson("indicators.ndjson"):
        expected = ids.indicator_id(indicator["observable_type"], indicator["value"])
        assert expected == indicator["id"]
