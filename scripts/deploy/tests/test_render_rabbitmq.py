"""The broker definitions are rendered from the bus topology and never drift from it."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "render_rabbitmq.py"
ROOT = Path(__file__).resolve().parents[3]
TOPOLOGY = ROOT / "schemas" / "bus-topology.v2.json"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("render_rabbitmq", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["render_rabbitmq"] = module
    spec.loader.exec_module(module)
    return module


render = _load()
Topo = dict[str, Any]


@pytest.fixture
def topology() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(TOPOLOGY.read_text(encoding="utf-8"))
    return loaded


def test_stages_have_topic_and_fanout_dead_letter_exchanges(topology: Topo) -> None:
    definitions = render.definitions(topology)
    kinds = {(e["name"], e["type"]) for e in definitions["exchanges"]}
    for stage in topology["stages"]:
        assert (stage["exchange"]["name"], "topic") in kinds
        assert (stage["dead_letter"]["exchange"], "fanout") in kinds


def test_stage_queues_are_quorum_with_dead_letter_and_limit(topology: Topo) -> None:
    queues = {q["name"]: q for q in render.definitions(topology)["queues"]}
    for stage in topology["stages"]:
        for queue in stage["queues"]:
            args = queues[queue["name"]]["arguments"]
            assert args == {
                "x-queue-type": "quorum",
                "x-dead-letter-exchange": stage["dead_letter"]["exchange"],
                "x-delivery-limit": topology["queue_defaults"]["delivery_limit"],
            }


def test_dead_letter_queues_are_quorum_and_bound(topology: Topo) -> None:
    definitions = render.definitions(topology)
    queues = {q["name"]: q for q in definitions["queues"]}
    bindings = {(b["source"], b["destination"], b["routing_key"]) for b in definitions["bindings"]}
    for stage in topology["stages"]:
        dead = stage["dead_letter"]
        assert queues[dead["queue"]]["arguments"] == {"x-queue-type": "quorum"}
        assert (dead["exchange"], dead["queue"], "") in bindings


def test_every_declared_binding_is_rendered(topology: Topo) -> None:
    bindings = {
        (b["source"], b["destination"], b["routing_key"])
        for b in render.definitions(topology)["bindings"]
    }
    for stage in topology["stages"]:
        for queue in stage["queues"]:
            for key in queue["bindings"]:
                assert (stage["exchange"]["name"], queue["name"], key) in bindings


def test_everything_lives_in_the_topology_vhost_and_is_durable(topology: Topo) -> None:
    definitions = render.definitions(topology)
    assert definitions["vhosts"] == [{"name": topology["vhost"]}]
    for kind in ("exchanges", "queues", "bindings"):
        for item in definitions[kind]:
            assert item["vhost"] == topology["vhost"]
    for item in definitions["exchanges"] + definitions["queues"]:
        assert item["durable"] is True
        assert item["auto_delete"] is False


def test_definitions_carry_no_users_or_credentials(topology: Topo) -> None:
    text = json.dumps(render.definitions(topology))
    assert "users" not in render.definitions(topology)
    assert "password" not in text


def test_permissions_are_least_privilege_and_anchored(topology: Topo) -> None:
    rows = {row[0]: row[1:] for row in render.permissions(topology)}
    assert set(rows) == set(topology["users"])
    assert rows["simulator"] == ("^$", r"^sentinel\.raw$", "^$")
    # The pipeline also publishes its own dead letters (ADR 0009 §6, plan 0007 P6a).
    assert rows["pipeline"] == (
        "^$",
        r"^(sentinel\.incidents|sentinel\.raw\.dlx)$",
        r"^sentinel\.raw\.normalise$",
    )
    assert rows["analysis"] == ("^$", r"^sentinel\.analysed$", r"^sentinel\.incidents\.analysis$")
    assert rows["connector"] == ("^$", "^$", r"^sentinel\.analysed\.opencti$")


def test_dead_letter_exchange_type_comes_from_the_topology(topology: Topo) -> None:
    changed = copy.deepcopy(topology)
    changed["stages"][0]["dead_letter"]["type"] = "topic"
    kinds = {e["name"]: e["type"] for e in render.definitions(changed)["exchanges"]}
    assert kinds[changed["stages"][0]["dead_letter"]["exchange"]] == "topic"


def test_bootstrap_never_grants_the_impersonator_tag() -> None:
    # bus-topology.v2.json dead_letter_headers: x-sentinel-* headers are trusted only while no
    # user on the vhost carries the impersonator tag (RabbitMQ then skips the user_id check).
    init = (ROOT / "deploy" / "rabbitmq" / "init.sh").read_text(encoding="utf-8")
    assert '"tags":""' in init
    assert "impersonator" not in init


def test_a_name_with_regex_metacharacters_is_escaped(topology: Topo) -> None:
    changed = copy.deepcopy(topology)
    changed["users"] = {"odd": {"publish": ["a.b+c"], "consume": []}}
    assert render.permissions(changed) == [("odd", "^$", r"^a\.b\+c$", "^$")]


def test_a_user_name_outside_the_safe_alphabet_is_refused(topology: Topo) -> None:
    changed = copy.deepcopy(topology)
    changed["users"] = {"bad user": {"publish": [], "consume": []}}
    with pytest.raises(render.TopologyError):
        render.permissions(changed)


def test_a_topology_without_stages_is_refused(topology: Topo) -> None:
    changed = copy.deepcopy(topology)
    changed["stages"] = []
    with pytest.raises(render.TopologyError):
        render.definitions(changed)


def test_committed_files_match_the_topology() -> None:
    assert render.main(["--check"]) == 0


def test_check_fails_when_a_committed_file_drifts(tmp_path: Path) -> None:
    out = tmp_path / "rabbitmq"
    assert render.main(["--out", str(out)]) == 0
    (out / "definitions.json").write_text("{}\n", encoding="utf-8")
    assert render.main(["--check", "--out", str(out)]) == 1


def test_check_fails_when_a_committed_file_is_missing(tmp_path: Path) -> None:
    assert render.main(["--check", "--out", str(tmp_path / "absent")]) == 1
