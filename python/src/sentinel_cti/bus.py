"""RabbitMQ topology for the OpenCTI publisher (consumer side).

Mirrors ``crates/sentinel-bus/src/lib.rs`` and ``schemas/bus-topology.v1.json``; the tests
check all three agree. See ``docs/adr/0002-rabbitmq-message-bus.md``.
"""

from __future__ import annotations

from typing import Final

VHOST: Final = "sentinel"
EXCHANGE: Final = "sentinel.alerts"
ROUTING_KEY_HIGH: Final = "alert.high"
ROUTING_KEY_CRITICAL: Final = "alert.critical"
QUEUE: Final = "sentinel.alerts.opencti"
QUEUE_BINDING: Final = "alert.*"
DELIVERY_LIMIT: Final = 5
DLX: Final = "sentinel.alerts.dlx"
DEAD_LETTER_QUEUE: Final = "sentinel.alerts.dead"
HEADER_UDM_VERSION: Final = "x-udm-version"
CONTENT_TYPE: Final = "application/json"
# Payload: a UDM WireIncident (schemas/udm/v1/udm.schema.json#/$defs/WireIncident).

# Consumer settings: ack only after OpenCTI accepted the bundle (at-least-once);
# idempotent STIX IDs make redelivery safe.
PREFETCH_COUNT: Final = 32
