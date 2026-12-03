"""Consumer topology must match the shared definition the Rust producer also checks."""

import json
from pathlib import Path
from typing import Any

from sentinel_cti import bus

TOPOLOGY = Path(__file__).parents[2] / "schemas" / "bus-topology.v1.json"


def test_constants_match_shared_topology() -> None:
    t: dict[str, Any] = json.loads(TOPOLOGY.read_text())
    assert t["vhost"] == bus.VHOST
    assert t["exchange"] == {"name": bus.EXCHANGE, "type": "topic"}
    assert t["routing_keys"] == {
        "high": bus.ROUTING_KEY_HIGH,
        "critical": bus.ROUTING_KEY_CRITICAL,
    }
    assert t["queue"]["name"] == bus.QUEUE
    assert t["queue"]["binding"] == bus.QUEUE_BINDING
    assert t["queue"]["type"] == "quorum"
    assert t["queue"]["delivery_limit"] == bus.DELIVERY_LIMIT
    assert t["dead_letter"] == {"exchange": bus.DLX, "queue": bus.DEAD_LETTER_QUEUE}
    assert t["headers"] == {"udm_version": bus.HEADER_UDM_VERSION}
    assert t["content_type"] == bus.CONTENT_TYPE
    assert "#/$defs/WireIncident" in t["payload"]
