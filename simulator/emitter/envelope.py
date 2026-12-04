"""CloudEvents 1.0 envelope for raw records (ADR 0006, structured mode).

`data` is the source-native record; normalisation is the code under test, so it is never
pre-normalised here. The id is the deterministic UDM log id.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from emitter.ids import log_id, span_id, trace_id

SPEC_VERSION = "1.0"
TYPE_PREFIX = "com.github.sensai-0x0.sentinel.raw"
TYPE_VERSION = "v2"
CONTENT_TYPE = "application/cloudevents+json"
ORIGIN = "synthetic"
SOURCE_TYPE_PATTERN = r"^[a-z0-9]+(-[a-z0-9]+)*$"
# The schema's SourceType maxLength: the key is echoed in routing keys and dead-letter reasons.
# The simulator is not a uv workspace member, so it mirrors the bound rather than importing
# sentinel_udm.primitives.SourceType; tests/test_envelope.py checks it against the schema.
SOURCE_TYPE_MAX_LEN = 64
_SOURCE_TYPE = re.compile(SOURCE_TYPE_PATTERN)
# RawRecord `type` (contract F5): the prefix, a bounded source type, and the version.
TYPE_PATTERN = r"^com\.github\.sensai-0x0\.sentinel\.raw\.[a-z0-9]+(-[a-z0-9]+)*\.v2$"
TYPE_MAX_LEN = len(TYPE_PREFIX) + 1 + SOURCE_TYPE_MAX_LEN + 1 + len(TYPE_VERSION)


class CloudEvent(BaseModel):
    """Schema of one emitted message. Used to validate output at the edge and in tests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    specversion: Literal["1.0"]
    id: str = Field(pattern=r"^log--[0-9a-f-]{36}$")
    source: str = Field(min_length=1)
    type: str = Field(pattern=TYPE_PATTERN, max_length=TYPE_MAX_LEN)
    time: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
    datacontenttype: Literal["application/json"]
    subject: str = Field(min_length=1)
    sentinelorigin: Literal["synthetic"]
    sentinelsourcetype: str = Field(pattern=SOURCE_TYPE_PATTERN, max_length=SOURCE_TYPE_MAX_LEN)
    traceparent: str = Field(pattern=r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")
    data: dict[str, Any]

    @model_validator(mode="after")
    def _type_names_the_source_type(self) -> CloudEvent:
        if self.type != f"{TYPE_PREFIX}.{self.sentinelsourcetype}.{TYPE_VERSION}":
            raise ValueError("RawRecord type does not name its sentinelsourcetype")
        return self


def iso_ms(moment: datetime) -> str:
    """RFC 3339 UTC with millisecond precision, e.g. 2026-12-01T09:00:00.000Z."""
    if moment.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def index_name(source_type: str, moment: datetime) -> str:
    return f"logs-{source_type}-{moment.astimezone(UTC):%Y.%m.%d}"


def build(
    *,
    simulation_id: str,
    sequence: int,
    source_type: str,
    time: datetime,
    data: Mapping[str, Any],
) -> dict[str, Any]:
    """Wrap a native record. Plain dict on the hot path; `CloudEvent` validates it in tests.

    `subject` is `<index>/<document id>` and `id` is `log_id(index, document id)` (ADR 0006),
    so the pipeline can resolve the record's identity without trusting the payload.
    """
    index = index_name(source_type, time)
    document_id = f"{simulation_id}-{sequence:012d}"
    identifier = log_id(index, document_id)
    return {
        "specversion": SPEC_VERSION,
        "id": identifier,
        "source": f"/sentinel/simulator/{simulation_id}/{source_type}",
        "type": f"{TYPE_PREFIX}.{source_type}.{TYPE_VERSION}",
        "time": iso_ms(time),
        "datacontenttype": "application/json",
        "subject": f"{index}/{document_id}",
        "sentinelorigin": ORIGIN,
        "sentinelsourcetype": source_type,
        "traceparent": f"00-{trace_id(identifier)}-{span_id(identifier)}-01",
        "data": dict(data),
    }


def routing_key(event: Mapping[str, Any]) -> str:
    """`raw.<source_type>` (ADR 0005), from the bounded `sentinelsourcetype`.

    The pipeline refuses a record whose routing key does not name its `sentinelsourcetype`, so
    the key is taken from that attribute and checked, never from the free `type` segment.
    """
    source_type = str(event["sentinelsourcetype"])
    if len(source_type) > SOURCE_TYPE_MAX_LEN or not _SOURCE_TYPE.fullmatch(source_type):
        raise ValueError(
            f"source type must match {SOURCE_TYPE_PATTERN} and be at most "
            f"{SOURCE_TYPE_MAX_LEN} bytes ({len(source_type)} bytes given)"
        )
    return f"raw.{source_type}"
