"""``sentinel_udm.bus`` equals ``schemas/bus-topology.v2.json`` (the Rust side checks the same)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sentinel_udm import bus

TOPOLOGY = Path(__file__).resolve().parents[3] / "schemas" / "bus-topology.v2.json"


@pytest.fixture(scope="module")
def topology() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(TOPOLOGY.read_text(encoding="utf-8"))
    return data


def test_top_level_constants(topology: dict[str, Any]) -> None:
    assert topology["topology_version"] == bus.TOPOLOGY_VERSION
    assert topology["vhost"] == bus.VHOST
    assert topology["content_type"] == bus.CONTENT_TYPE
    assert topology["headers"] == {
        "udm_version": bus.HEADER_UDM_VERSION,
        "traceparent": bus.HEADER_TRACEPARENT,
        "tracestate": bus.HEADER_TRACESTATE,
    }
    assert topology["queue_defaults"]["type"] == bus.QUEUE_TYPE
    assert topology["queue_defaults"]["delivery_limit"] == bus.DELIVERY_LIMIT


def test_top_level_keys(topology: dict[str, Any]) -> None:
    """Exactly these keys: a key added to the file alone fails here (and in ``sentinel-bus``)."""
    assert sorted(k for k in topology if not k.startswith("$")) == [
        "content_type",
        "dead_letter_headers",
        "headers",
        "queue_defaults",
        "stages",
        "topology_version",
        "users",
        "vhost",
    ]


def _stage_json(stage: bus.Stage) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": stage.name,
        "exchange": {"name": stage.exchange, "type": stage.exchange_type},
        "routing_key": stage.routing_key,
        "publisher": stage.publisher,
        "queues": [
            {"name": q.name, "bindings": list(q.bindings), "consumer": q.consumer}
            for q in stage.queues
        ],
        "dead_letter": {
            "exchange": stage.dlx,
            "type": stage.dlx_type,
            "queue": stage.dead_letter_queue,
        },
    }
    if stage.routing_keys:
        out["routing_keys"] = dict(stage.routing_keys)
    return out


def test_stages(topology: dict[str, Any]) -> None:
    expected = [{k: v for k, v in s.items() if k != "payload"} for s in topology["stages"]]
    assert [_stage_json(s) for s in bus.STAGES] == expected


def test_payload_types_are_the_cloudevent_types(topology: dict[str, Any]) -> None:
    payloads = {s["name"]: s["payload"] for s in topology["stages"]}
    assert "#/$defs/RawRecord" in payloads["raw"]
    assert "incident.correlated.v2" in payloads["incidents"]
    assert bus.CE_TYPE_INCIDENT_CORRELATED.endswith("incident.correlated.v2")
    assert "incident.analysed.v2" in payloads["analysed"]
    assert bus.CE_TYPE_INCIDENT_ANALYSED.endswith("incident.analysed.v2")
    assert bus.ce_type_raw("sysmon") == "com.github.sensai-0x0.sentinel.raw.sysmon.v2"


def test_users(topology: dict[str, Any]) -> None:
    as_lists = {user: {k: list(v) for k, v in perms.items()} for user, perms in bus.USERS.items()}
    assert as_lists == topology["users"]


def test_dead_letter_headers(topology: dict[str, Any]) -> None:
    expected = {k: v for k, v in topology["dead_letter_headers"].items() if not k.startswith("$")}
    assert expected == {
        "exchange": bus.PIPELINE_DEAD_LETTER_EXCHANGE,
        "authoritative_when": {
            "user_id": bus.DEAD_LETTER_AUTHORITATIVE_USER_ID,
            "header_absent": bus.HEADER_X_DEATH,
        },
        "kind": {"header": bus.HEADER_DEAD_LETTER_KIND, "values": list(bus.DEAD_LETTER_KINDS)},
        "reason": {
            "header": bus.HEADER_DEAD_LETTER_REASON,
            "format": bus.DEAD_LETTER_REASON_FORMAT,
            "max_bytes": bus.DEAD_LETTER_REASON_MAX_BYTES,
        },
        "stage": {"header": bus.HEADER_DEAD_LETTER_STAGE, "values": list(bus.DEAD_LETTER_STAGES)},
    }


def test_dead_letter_exchanges_are_fanout() -> None:
    assert {stage.dlx_type for stage in bus.STAGES} == {bus.DEAD_LETTER_EXCHANGE_TYPE}
    assert bus.DEAD_LETTER_EXCHANGE_TYPE == "fanout"


@pytest.mark.parametrize(
    ("user_id", "has_x_death", "authoritative"),
    [
        ("pipeline", False, True),
        ("pipeline", True, False),
        (None, False, False),
        (None, True, False),
        ("simulator", False, False),
        ("Pipeline", False, False),
        ("pipeline ", False, False),
        ("", False, False),
    ],
)
def test_dead_letter_headers_are_authoritative_only_from_the_pipeline_without_x_death(
    user_id: str | None, has_x_death: bool, authoritative: bool
) -> None:
    """The broker keeps every original header when it dead-letters, so trust needs both checks."""
    assert bus.DEAD_LETTER_AUTHORITATIVE_USER_ID == "pipeline"
    assert bus.dead_letter_headers_authoritative(user_id, has_x_death=has_x_death) is authoritative


def test_only_the_pipeline_publishes_dead_letters_and_only_to_the_raw_dlx() -> None:
    """ADR 0009 §6: only the pipeline publishes to a dead-letter exchange, the raw one."""
    assert bus.RAW.dlx == bus.PIPELINE_DEAD_LETTER_EXCHANGE
    assert bus.USERS["pipeline"]["consume"] == (bus.RAW.queues[0].name,)
    for user, perms in bus.USERS.items():
        for stage in bus.STAGES:
            expected = user == "pipeline" and stage is bus.RAW
            assert (stage.dlx in perms["publish"]) is expected, (user, stage.name)


def test_dead_letter_header_names_are_distinct_and_sentinel_owned() -> None:
    names = (
        bus.HEADER_DEAD_LETTER_KIND,
        bus.HEADER_DEAD_LETTER_REASON,
        bus.HEADER_DEAD_LETTER_STAGE,
    )
    assert len(set(names)) == len(names)
    assert all(name.startswith("x-sentinel-dead-letter-") for name in names)
    assert bus.HEADER_UDM_VERSION not in names


def test_connector_consumes_only_high_and_critical() -> None:
    (queue,) = bus.ANALYSED.queues
    assert bus.CONNECTOR_QUEUE == queue.name == "sentinel.analysed.opencti"
    assert set(queue.bindings) == {
        bus.ANALYSED.routing_key_for("high"),
        bus.ANALYSED.routing_key_for("critical"),
    }
