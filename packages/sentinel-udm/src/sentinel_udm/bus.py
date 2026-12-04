"""RabbitMQ topology v2 (ADR 0005, ADR 0006), mirroring ``schemas/bus-topology.v2.json``.

The constants are declared here, not read from the file at import time, so the package does no
I/O and works outside a repository checkout. ``tests/test_bus.py`` asserts that every value equals
the JSON, and ``crates/sentinel-bus`` does the same on the Rust side.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

TOPOLOGY_VERSION: Final = "2"
VHOST: Final = "sentinel"
CONTENT_TYPE: Final = "application/cloudevents+json; charset=utf-8"
"""AMQP ``content_type`` of every message: CloudEvents 1.0, structured mode."""

HEADER_UDM_VERSION: Final = "x-udm-version"
HEADER_TRACEPARENT: Final = "traceparent"
HEADER_TRACESTATE: Final = "tracestate"

QUEUE_TYPE: Final = "quorum"
DELIVERY_LIMIT: Final = 5

# Consumer setting, not part of the topology file: ack only after the output is confirmed
# (at-least-once); deterministic IDs make redelivery safe.
PREFETCH_COUNT: Final = 32

Severity = Literal["medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class Queue:
    name: str
    bindings: tuple[str, ...]
    consumer: str


@dataclass(frozen=True, slots=True)
class Stage:
    name: str
    exchange: str
    exchange_type: str
    routing_key: str
    routing_keys: dict[str, str]
    publisher: str
    queues: tuple[Queue, ...]
    dlx: str
    dead_letter_queue: str

    def routing_key_for(self, severity: Severity) -> str:
        return self.routing_keys[severity]


_INCIDENT_ROUTING_KEYS: Final = {
    "medium": "incident.medium",
    "high": "incident.high",
    "critical": "incident.critical",
}

RAW: Final = Stage(
    name="raw",
    exchange="sentinel.raw",
    exchange_type="topic",
    routing_key="raw.<source_type>",
    routing_keys={},
    publisher="simulator",
    queues=(Queue("sentinel.raw.normalise", ("raw.#",), "pipeline"),),
    dlx="sentinel.raw.dlx",
    dead_letter_queue="sentinel.raw.dead",
)

INCIDENTS: Final = Stage(
    name="incidents",
    exchange="sentinel.incidents",
    exchange_type="topic",
    routing_key="incident.<severity>",
    routing_keys=dict(_INCIDENT_ROUTING_KEYS),
    publisher="pipeline",
    queues=(Queue("sentinel.incidents.analysis", ("incident.*",), "analysis"),),
    dlx="sentinel.incidents.dlx",
    dead_letter_queue="sentinel.incidents.dead",
)

ANALYSED: Final = Stage(
    name="analysed",
    exchange="sentinel.analysed",
    exchange_type="topic",
    routing_key="incident.<severity>",
    routing_keys=dict(_INCIDENT_ROUTING_KEYS),
    publisher="analysis",
    queues=(
        Queue("sentinel.analysed.opencti", ("incident.high", "incident.critical"), "connector"),
    ),
    dlx="sentinel.analysed.dlx",
    dead_letter_queue="sentinel.analysed.dead",
)

STAGES: Final = (RAW, INCIDENTS, ANALYSED)

# What the OpenCTI connector consumes.
CONNECTOR_QUEUE: Final = ANALYSED.queues[0].name

# Dead letters the pipeline publishes itself (ADR 0009 §6): to the raw stage's dead-letter exchange,
# with the original body and these headers. Values never echo record content. A message the broker
# dead-letters on its own (delivery limit, reject) carries only ``x-death``.
PIPELINE_DEAD_LETTER_EXCHANGE: Final = RAW.dlx
HEADER_DEAD_LETTER_KIND: Final = "x-sentinel-dead-letter-kind"
HEADER_DEAD_LETTER_REASON: Final = "x-sentinel-dead-letter-reason"
HEADER_DEAD_LETTER_STAGE: Final = "x-sentinel-stage"
DEAD_LETTER_KINDS: Final = (
    "unsupported",
    "unsupported_version",
    "malformed",
    "oversized",
    "poison",
    "internal_error",
    "unpublishable",
)
"""Every value of ``HEADER_DEAD_LETTER_KIND``."""
DEAD_LETTER_STAGES: Final = ("classify", "normalise", "worker")
"""Every value of ``HEADER_DEAD_LETTER_STAGE``: stages inside the pipeline, not bus stages."""
DEAD_LETTER_REASON_MAX_BYTES: Final = 256
"""The longest ``HEADER_DEAD_LETTER_REASON`` value, in bytes of UTF-8."""

# Broker permissions per service user (vhost ``sentinel``).
USERS: Final[dict[str, dict[str, tuple[str, ...]]]] = {
    "simulator": {"publish": ("sentinel.raw",), "consume": ()},
    "pipeline": {
        "publish": ("sentinel.incidents", PIPELINE_DEAD_LETTER_EXCHANGE),
        "consume": ("sentinel.raw.normalise",),
    },
    "analysis": {"publish": ("sentinel.analysed",), "consume": ("sentinel.incidents.analysis",)},
    "connector": {"publish": (), "consume": ("sentinel.analysed.opencti",)},
}

# CloudEvents ``type`` values (udm.schema.json): payload of each stage.
CE_TYPE_PREFIX: Final = "com.github.sensai-0x0.sentinel"
CE_TYPE_INCIDENT_CORRELATED: Final = f"{CE_TYPE_PREFIX}.incident.correlated.v2"
CE_TYPE_INCIDENT_ANALYSED: Final = f"{CE_TYPE_PREFIX}.incident.analysed.v2"


def ce_type_raw(source_type: str) -> str:
    """CloudEvents ``type`` of a raw record from ``source_type`` (e.g. ``sysmon``)."""
    return f"{CE_TYPE_PREFIX}.raw.{source_type}.v2"
