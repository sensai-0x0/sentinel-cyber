"""Shared primitive types and base classes for the canonical model v2 (``udm.schema.json``).

Two base classes encode the openness rule of ADR 0006:

* :class:`StandardModel`: OCSF and STIX objects. ``extra="allow"`` so further OCSF 1.10.0 / STIX
  2.1 attributes survive a round trip unchanged (forward compatible).
* :class:`SentinelModel`: Sentinel-owned objects. ``extra="forbid"``: an unknown field is an error.

Both are frozen. Numbers and booleans are strict (no ``"4"`` → 4, no ``true`` → 1, no ``4.0`` → 4),
because JSON Schema and the Rust mirror reject those too. Timestamps stay strings so a round trip is
byte-for-byte lossless; :func:`parse_timestamp` gives a ``datetime`` when code compares them.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Final, Literal

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, Strict

JsonObject = dict[str, Any]
"""A raw JSON object: event bodies, ``unmapped``, free-form OCSF/STIX sub-objects."""

UDM_VERSION: Final = "2"
OCSF_VERSION: Final = "1.10.0"


class StandardModel(BaseModel):
    """An OCSF or STIX object: open to further standard attributes."""

    model_config = ConfigDict(extra="allow", frozen=True, populate_by_name=False)


class SentinelModel(BaseModel):
    """A Sentinel-owned object: closed."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=False)


def dump(model: BaseModel) -> JsonObject:
    """The JSON form of ``model``: only fields that were present (lossless round trip)."""
    data: JsonObject = model.model_dump(mode="json", by_alias=True, exclude_unset=True)
    return data


def dumps(model: BaseModel) -> bytes:
    """Compact JSON bytes of :func:`dump`."""
    return model.model_dump_json(by_alias=True, exclude_unset=True).encode()


# ------------------------------------------------------------------------------- strict numbers


def strict_int(value: object) -> object:
    """Reject bools and floats before a ``Literal[int, ...]`` sees them (pydantic coerces both)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("must be an integer")  # noqa: TRY004 - pydantic needs ValueError
    return value


StrictIntCheck: Final = BeforeValidator(strict_int)
Int = Annotated[int, Strict()]
Float = Annotated[float, Strict()]
Bool = Annotated[bool, Strict()]
NonEmptyStr = Annotated[str, Field(min_length=1)]

EpochMillis = Annotated[int, Strict(), Field(ge=0)]
"""OCSF ``timestamp_t``: milliseconds since the Unix epoch."""

# ------------------------------------------------------------------------------------ timestamps

TIMESTAMP_PATTERN: Final = (
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,6})?Z$"
)


def _check_calendar(value: str) -> str:
    parse_timestamp(value)  # the pattern allows Feb 30 and Apr 31; the calendar does not
    return value


Timestamp = Annotated[str, Field(pattern=TIMESTAMP_PATTERN), AfterValidator(_check_calendar)]
"""RFC 3339 UTC: uppercase T and Z, at most 6 fraction digits, no leap seconds (= schema, Rust)."""


def parse_timestamp(value: str) -> datetime:
    """A :data:`Timestamp` as an aware UTC ``datetime``."""
    return datetime.fromisoformat(value).astimezone(UTC)


# ------------------------------------------------------------------------------------------ IDs

_UUID: Final = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _id(prefix: str) -> object:
    """The pattern constraint for a ``<prefix>--<uuid>`` ID."""
    return Field(pattern=rf"^{prefix}--{_UUID}$")


LogId = Annotated[str, _id("log")]
EventId = Annotated[str, _id("evt")]
EntityId = Annotated[str, _id("ent")]
FindingId = Annotated[str, _id("fnd")]
IncidentId = Annotated[str, _id("inc")]
AnalysisId = Annotated[str, _id("ana")]
ScenarioId = Annotated[str, _id("scn")]
StixIndicatorId = Annotated[str, _id("indicator")]
EvidenceRef = Annotated[str, Field(pattern=rf"^((evt|ent|fnd)--{_UUID}|indicator--{_UUID})$")]
"""Anything an analysis claim may cite: an event, entity, finding or STIX indicator ID."""

TechniqueId = Annotated[str, Field(pattern=r"^(AML\.)?T[0-9]{4}(\.[0-9]{3})?$")]
"""MITRE ATT&CK (``T1003.001``) or MITRE ATLAS (``AML.T0051.001``) technique or sub-technique."""
TacticId = Annotated[str, Field(pattern=r"^(AML\.)?TA[0-9]{4}$")]
"""MITRE ATT&CK (``TA0006``) or MITRE ATLAS (``AML.TA0005``) tactic."""
SOURCE_TYPE_MAX_LEN: Final = 64
SourceType = Annotated[
    str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=SOURCE_TYPE_MAX_LEN)
]
"""A source type key: echoed in routing keys and dead-letter reasons, so at most 64 bytes."""

SAFE_TOKEN_PATTERN: Final = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"  # noqa: S105 - a regex, not a secret
SafeToken = Annotated[str, Field(pattern=SAFE_TOKEN_PATTERN)]
"""A plain identifier that is safe to write into triage reasons (analyst names and versions)."""
ModelId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")]

# ---------------------------------------------------------------------------------------- enums

Origin = Literal["synthetic", "production", "replay"]
OriginLabel = Literal["origin:synthetic", "origin:production", "origin:replay"]
ORIGIN_LABEL_PREFIX: Final = "origin:"
ORIGIN_LABELS: Final[frozenset[str]] = frozenset(
    {"origin:synthetic", "origin:production", "origin:replay"}
)
Tlp = Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]

SeverityId = Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 99], StrictIntCheck]
"""OCSF: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal, 99 Other."""
SentinelSeverityId = Annotated[Literal[0, 1, 2, 3, 4, 5, 99], StrictIntCheck]
"""What Sentinel assigns to findings and incidents: OCSF severity without 6 Fatal."""
ForwardedSeverityId = Annotated[Literal[4, 5], StrictIntCheck]
FORWARDED_SEVERITY_IDS: Final[frozenset[int]] = frozenset({4, 5})
SEVERITY_NAMES: Final[dict[int, str]] = {
    0: "Unknown",
    1: "Informational",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
    6: "Fatal",
    99: "Other",
}


def severity_rank(severity_id: int) -> int:
    """Order for severity comparisons: Unknown (0) and Other (99) rank lowest (= Rust ``rank``)."""
    return 0 if severity_id in (0, 99) else severity_id


def check_origin_labels(labels: tuple[str, ...]) -> tuple[str, ...]:
    """Schema rule for ``labels``: exactly one ``origin:*`` label from :data:`OriginLabel`."""
    count = sum(1 for label in labels if label in ORIGIN_LABELS)
    if count != 1:
        raise ValueError(f"must contain exactly one origin label, found {count}")
    return labels


def origin_of(labels: tuple[str, ...]) -> str | None:
    """The origin named by the first ``origin:*`` label, if any."""
    for label in labels:
        if label.startswith(ORIGIN_LABEL_PREFIX):
            return label.removeprefix(ORIGIN_LABEL_PREFIX)
    return None


Labels = Annotated[tuple[str, ...], AfterValidator(check_origin_labels)]
