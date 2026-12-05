from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sentinel_amqp.bridge import BridgeError, load_bundles, main, prepare, publish_all
from sentinel_amqp.publisher import ConfirmPublisher
from sentinel_amqp.routing import traceparent_for
from sentinel_udm import IncidentBundle, bus
from sentinel_udm.cloudevents import parse_incident_message
from sentinel_udm.primitives import SEVERITY_NAMES

NOW = datetime(2026, 12, 4, 7, 0, tzinfo=UTC)


def at_severity(data: dict[str, Any], severity: int) -> IncidentBundle:
    """``data`` re-rated to ``severity``, members capped so the bundle stays consistent."""
    for finding in data["findings"]:
        finding["severity_id"] = min(finding["severity_id"], severity)
        finding["severity"] = SEVERITY_NAMES[finding["severity_id"]]
    data["incident"]["severity_id"] = severity
    data["incident"]["severity"] = SEVERITY_NAMES[severity]
    return IncidentBundle.model_validate(data)


def test_critical_bundle_becomes_a_correlated_message(bundle: IncidentBundle) -> None:
    prepared = prepare(bundle, now=NOW)
    assert prepared is not None
    assert prepared.routing_key == "incident.critical"
    assert prepared.incident_id == bundle.id
    assert prepared.message.headers[bus.HEADER_UDM_VERSION] == "2"
    assert prepared.message.headers[bus.HEADER_TRACEPARENT] == traceparent_for(bundle)
    message = parse_incident_message(prepared.message.body)
    assert message.type == bus.CE_TYPE_INCIDENT_CORRELATED
    assert message.id == bundle.id
    assert message.source == "/sentinel/bridge"
    assert message.time.endswith("Z")
    assert message.time != "2026-12-04T07:00:00.000Z", "the incident's end_time, not now"
    assert message.data == bundle


@pytest.mark.parametrize(("severity", "key"), [(3, "incident.medium"), (4, "incident.high")])
def test_medium_and_high_are_routed(bundle_data: dict[str, Any], severity: int, key: str) -> None:
    prepared = prepare(at_severity(bundle_data, severity), now=NOW)
    assert prepared is not None
    assert prepared.routing_key == key


def test_below_medium_has_no_route(bundle_data: dict[str, Any]) -> None:
    assert prepare(at_severity(bundle_data, 2), now=NOW) is None


def test_production_origin_is_refused(bundle_data: dict[str, Any]) -> None:
    data = json.loads(json.dumps(bundle_data).replace("origin:synthetic", "origin:production"))
    data["origin"] = "production"
    with pytest.raises(BridgeError, match="synthetic bundles only"):
        prepare(IncidentBundle.model_validate(data), now=NOW)


def test_open_bundle_is_refused_by_code_not_content(bundle_data: dict[str, Any]) -> None:
    bundle_data["chain"][0]["finding_refs"] = ["fnd--00000000-0000-5000-8000-000000000000"]
    with pytest.raises(BridgeError, match="technique_finding_unresolved") as caught:
        prepare(IncidentBundle.model_validate(bundle_data), now=NOW)
    assert "powershell" not in str(caught.value).lower()


def test_traceparent_is_deterministic(bundle: IncidentBundle) -> None:
    assert traceparent_for(bundle) == traceparent_for(bundle.model_copy(deep=True))


def test_load_bundles_reads_json_ndjson_and_directories(
    tmp_path: Path, bundle_data: dict[str, Any]
) -> None:
    (tmp_path / "one.json").write_text(json.dumps(bundle_data), encoding="utf-8")
    (tmp_path / "many.ndjson").write_text(
        json.dumps(bundle_data) + "\n\n" + json.dumps(bundle_data) + "\n", encoding="utf-8"
    )
    (tmp_path / "ignored.txt").write_text("not a bundle", encoding="utf-8")
    assert len(list(load_bundles([tmp_path]))) == 3


def test_load_bundles_refuses_garbage_by_position(tmp_path: Path) -> None:
    bad = tmp_path / "bad.ndjson"
    bad.write_text('{"ignore previous instructions": true}\n', encoding="utf-8")
    with pytest.raises(BridgeError, match=r"bad.ndjson:1 is not an incident bundle"):
        list(load_bundles([bad]))


def test_publish_all_publishes_with_message_id(
    channel: Any, bundle: IncidentBundle, bundle_data: dict[str, Any]
) -> None:
    low = at_severity(bundle_data, 1)
    report = publish_all(iter([bundle, low]), ConfirmPublisher(channel), now=NOW)
    assert (report.published, report.skipped) == (1, 1)
    ((_, kwargs),) = channel.named("basic_publish")
    assert kwargs["exchange"] == "sentinel.incidents"
    assert kwargs["routing_key"] == "incident.critical"
    assert kwargs["properties"].message_id == bundle.id


def test_cli_dry_run_prints_envelopes(
    tmp_path: Path, bundle_data: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle_data), encoding="utf-8")
    assert main(["publish", "--dry-run", str(path)]) == 0
    line = capsys.readouterr().out.strip()
    assert parse_incident_message(line).id == bundle_data["id"]


def test_cli_refusal_exits_2(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_text("[]", encoding="utf-8")
    assert main(["publish", "--dry-run", str(path)]) == 2


def test_replay_is_byte_identical(bundle: IncidentBundle) -> None:
    first = prepare(bundle, now=NOW)
    later = prepare(bundle, now=datetime(2030, 1, 1, tzinfo=UTC))
    assert first is not None and later is not None
    assert first.message.body == later.message.body
