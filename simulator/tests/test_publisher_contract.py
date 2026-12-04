"""The publisher's AMQP properties follow the bus contract (`schemas/bus-topology.v2.json`).

The pipeline refuses a record whose content type is not exactly the contract's, or whose
`x-udm-version` is absent or not the current UDM version (`sentinel-pipeline` classify), so a
publisher that drifts from the contract has every record dead-lettered. Plan 0007, P6a security
review, finding M4.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pika

from emitter.publishers import rabbitmq

ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY = ROOT / "schemas" / "bus-topology.v2.json"
UDM_SCHEMA = ROOT / "schemas" / "udm" / "v2" / "udm.schema.json"


def _load(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def test_content_type_is_the_contract_content_type() -> None:
    assert _load(TOPOLOGY)["content_type"] == rabbitmq.CONTENT_TYPE


def test_udm_version_header_name_and_value_follow_the_contract() -> None:
    assert _load(TOPOLOGY)["headers"]["udm_version"] == rabbitmq.HEADER_UDM_VERSION
    assert _load(UDM_SCHEMA)["$defs"]["UdmVersion"]["const"] == rabbitmq.UDM_VERSION


def test_every_publish_carries_the_contract_properties() -> None:
    properties = rabbitmq.publish_properties()
    assert properties.content_type == _load(TOPOLOGY)["content_type"]
    assert properties.headers == {rabbitmq.HEADER_UDM_VERSION: rabbitmq.UDM_VERSION}
    assert properties.delivery_mode == pika.DeliveryMode.Persistent.value
