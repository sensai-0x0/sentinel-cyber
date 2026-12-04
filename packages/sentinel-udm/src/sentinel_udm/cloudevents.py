"""CloudEvents 1.0 structured-mode envelopes on the AMQP binding (ADR 0005, ADR 0006).

The AMQP message body is the JSON envelope; its ``content_type`` and application headers come
from the topology (:mod:`sentinel_udm.bus`). Two payloads exist:

* :class:`RawRecord`: a source-native record on ``sentinel.raw``.
* :class:`IncidentMessage`: an :class:`~sentinel_udm.model.IncidentBundle` on
  ``sentinel.incidents`` (``incident.correlated.v2``) or ``sentinel.analysed``
  (``incident.analysed.v2``).

Both envelopes are closed, as the schema closes them (``unevaluatedProperties: false``).
Parsing never evaluates content; validation errors are pydantic ``ValidationError``s.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Annotated, Any, Final, Literal

from pydantic import Field, model_validator

from sentinel_udm import bus
from sentinel_udm.model import IncidentBundle
from sentinel_udm.primitives import (
    SOURCE_TYPE_MAX_LEN,
    UDM_VERSION,
    IncidentId,
    JsonObject,
    LogId,
    NonEmptyStr,
    Origin,
    SentinelModel,
    SourceType,
    Timestamp,
)

SPEC_VERSION: Final = "1.0"
INCIDENT_DATASCHEMA: Final = (
    "https://sentinel-cyber/schemas/udm/v2/udm.schema.json#/$defs/IncidentBundle"
)
_TYPE_PATTERN: Final = r"^com\.github\.sensai-0x0\.sentinel\.[a-z0-9]+(\.[a-z0-9-]+)*\.v2$"
_RAW_TYPE_PREFIX: Final = "com.github.sensai-0x0.sentinel.raw."
_RAW_TYPE_SUFFIX: Final = ".v2"
# The segment is a SourceType: its form and its 64-byte bound (contract review F5).
_RAW_TYPE_PATTERN: Final = r"^com\.github\.sensai-0x0\.sentinel\.raw\.[a-z0-9]+(-[a-z0-9]+)*\.v2$"
RawEventType = Annotated[
    str,
    Field(
        pattern=_RAW_TYPE_PATTERN,
        max_length=len(_RAW_TYPE_PREFIX) + SOURCE_TYPE_MAX_LEN + len(_RAW_TYPE_SUFFIX),
    ),
]

TraceParent = Annotated[str, Field(pattern=r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")]
IncidentEventType = Literal[
    "com.github.sensai-0x0.sentinel.incident.correlated.v2",
    "com.github.sensai-0x0.sentinel.incident.analysed.v2",
]


class RawRecord(SentinelModel):
    """A source-native record. ``subject`` = ``<index>/<document id>``; ``data`` is the original."""

    specversion: Literal["1.0"]
    id: LogId
    source: NonEmptyStr
    type: RawEventType
    time: Timestamp
    subject: NonEmptyStr
    datacontenttype: Literal["application/json", "text/plain"]
    dataschema: str | None = None
    sentinelorigin: Origin
    sentinelsourcetype: SourceType
    traceparent: TraceParent | None = None
    data: JsonObject | str

    @model_validator(mode="after")
    def _type_names_source_type(self) -> RawRecord:
        """The ``type`` segment must be ``sentinelsourcetype`` (contract review F5). JSON Schema
        cannot compare two attributes, so the mirror does. Neither value is echoed."""
        if self.type != f"{_RAW_TYPE_PREFIX}{self.sentinelsourcetype}{_RAW_TYPE_SUFFIX}":
            raise ValueError("RawRecord type does not name its sentinelsourcetype")
        return self


class IncidentMessage(SentinelModel):
    """An incident bundle on ``sentinel.incidents`` or ``sentinel.analysed``."""

    specversion: Literal["1.0"]
    id: IncidentId
    source: NonEmptyStr
    type: IncidentEventType
    time: Timestamp
    subject: NonEmptyStr | None = None
    datacontenttype: Literal["application/json"]
    dataschema: str | None = None
    sentinelorigin: Origin
    sentinelsourcetype: SourceType | None = None
    traceparent: TraceParent | None = None
    data: IncidentBundle


@dataclass(frozen=True, slots=True)
class AmqpMessage:
    """What to hand to the AMQP client: body, ``content_type`` and application headers."""

    body: bytes
    content_type: str = bus.CONTENT_TYPE
    headers: dict[str, str] = field(default_factory=dict)


def is_structured_content_type(content_type: str | None) -> bool:
    """True for ``application/cloudevents+json`` with no charset or ``charset=utf-8``."""
    if content_type is None:
        return False
    media_type, *params = (part.strip().lower() for part in content_type.split(";"))
    if media_type != "application/cloudevents+json":
        return False
    for param in params:
        name, _, value = param.partition("=")
        if name.strip() != "charset" or value.strip().strip('"') != "utf-8":
            return False
    return True


def parse_incident_message(body: bytes | str) -> IncidentMessage:
    """Validate a structured-mode body as an :class:`IncidentMessage`.

    Raises ``ValidationError``.
    """
    return IncidentMessage.model_validate_json(body)


def parse_raw_record(body: bytes | str) -> RawRecord:
    """Validate a structured-mode body as a :class:`RawRecord`. Raises ``ValidationError``."""
    return RawRecord.model_validate_json(body)


def build_incident_message(
    bundle: IncidentBundle,
    *,
    event_type: IncidentEventType,
    source: str,
    time: str,
    traceparent: str | None = None,
) -> IncidentMessage:
    """Wrap ``bundle``: ``id`` and ``subject`` are the bundle ID, origin is the bundle's."""
    fields: dict[str, Any] = {
        "specversion": SPEC_VERSION,
        "id": bundle.id,
        "source": source,
        "type": event_type,
        "time": time,
        "subject": bundle.id,
        "datacontenttype": "application/json",
        "dataschema": INCIDENT_DATASCHEMA,
        "sentinelorigin": bundle.origin,
        "data": bundle,
    }
    if traceparent is not None:
        fields["traceparent"] = traceparent
    return IncidentMessage.model_validate(fields)


def encode(message: RawRecord | IncidentMessage, *, tracestate: str | None = None) -> AmqpMessage:
    """Structured-mode AMQP message: JSON body, CloudEvents content type, topology headers."""
    headers = {bus.HEADER_UDM_VERSION: UDM_VERSION}
    if message.traceparent is not None:
        headers[bus.HEADER_TRACEPARENT] = message.traceparent
    if tracestate is not None:
        headers[bus.HEADER_TRACESTATE] = tracestate
    body = message.model_dump_json(by_alias=True, exclude_unset=True).encode()
    return AmqpMessage(body=body, content_type=bus.CONTENT_TYPE, headers=headers)


def envelope_problems(message: IncidentMessage) -> tuple[str, ...]:
    """Envelope attributes that contradict the bundle they carry (IDs and field names only)."""
    problems: list[str] = []
    bundle = message.data
    if message.id != bundle.id:
        problems.append(f"envelope id {message.id} is not bundle id {bundle.id}")
    if message.subject is not None and message.subject != bundle.id:
        problems.append(f"envelope subject is not bundle id {bundle.id}")
    if message.sentinelorigin != bundle.origin:
        problems.append(
            f"envelope sentinelorigin {message.sentinelorigin} is not bundle origin {bundle.origin}"
        )
    return tuple(problems)
