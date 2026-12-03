"""Pydantic mirror of the Sentinel Unified Data Model v1.

Source of truth is ``schemas/udm/v1/udm.schema.json`` (ADR 0003). Every ``$defs`` type that
travels as an object has a model here; ``tests/test_udm.py`` proves the examples and the
reference scenario parse, and that what we dump validates against the schema again.

Referential integrity (the completeness invariant) is not expressible in the schema; it lives
in :mod:`sentinel_cti.integrity`.

Event and log content is attacker-controlled. The free-form ``attributes``/``raw`` fields are
carried as data and never interpreted.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

UDM_VERSION: Final = "1"

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _id_pattern(prefix: str) -> str:
    return rf"^{prefix}--{_UUID}$"


LogId = Annotated[str, StringConstraints(pattern=_id_pattern("log"))]
EventId = Annotated[str, StringConstraints(pattern=_id_pattern("evt"))]
EntityId = Annotated[str, StringConstraints(pattern=_id_pattern("ent"))]
FindingId = Annotated[str, StringConstraints(pattern=_id_pattern("fnd"))]
IncidentId = Annotated[str, StringConstraints(pattern=_id_pattern("inc"))]
AnalysisId = Annotated[str, StringConstraints(pattern=_id_pattern("ana"))]
IndicatorId = Annotated[str, StringConstraints(pattern=_id_pattern("ind"))]
ScenarioId = Annotated[str, StringConstraints(pattern=_id_pattern("scn"))]
EvidenceRef = Annotated[str, StringConstraints(pattern=_id_pattern("(?:evt|ent|fnd|ind)"))]
"""Any object an analysis claim may cite: an event, entity, finding or indicator."""

TechniqueId = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
Tactic = Annotated[str, StringConstraints(pattern=r"^[a-z]+(-[a-z]+)*$")]
NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]
Confidence = Annotated[float, Field(ge=0.0, le=1.0)]
UdmVersion = Literal["1"]


def _require_z_suffix(value: object) -> object:
    # The schema pins timestamps to RFC 3339 with a literal ``Z``; "+00:00" is not accepted.
    if isinstance(value, str) and not value.endswith("Z"):
        raise ValueError("timestamp must be RFC 3339 UTC with a 'Z' suffix")
    return value


def _require_utc(value: datetime) -> datetime:
    if value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be UTC")
    return value


Timestamp = Annotated[
    AwareDatetime, BeforeValidator(_require_z_suffix), AfterValidator(_require_utc)
]
"""Timezone-aware UTC datetime; serialises back to ``...Z``."""


# --------------------------------------------------------------------------------------- enums


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Total order, informational = 0 … critical = 4. Compare ranks, never strings."""
        return _SEVERITY_RANK[self]

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank

    @property
    def is_forwardable(self) -> bool:
        """Only high and critical cross the wire (CLAUDE.md invariant 2)."""
        return self.at_least(Severity.HIGH)


_SEVERITY_RANK: Final[dict[Severity, int]] = {s: i for i, s in enumerate(Severity)}


def _require_forwardable(value: Severity) -> Severity:
    if not value.is_forwardable:
        raise ValueError("severity must be high or critical")
    return value


ForwardedSeverity = Annotated[Severity, AfterValidator(_require_forwardable)]


class Origin(StrEnum):
    SYNTHETIC = "synthetic"
    PRODUCTION = "production"
    REPLAY = "replay"


class Tlp(StrEnum):
    CLEAR = "TLP:CLEAR"
    GREEN = "TLP:GREEN"
    AMBER = "TLP:AMBER"
    AMBER_STRICT = "TLP:AMBER+STRICT"
    RED = "TLP:RED"


class EntityType(StrEnum):
    HOST = "host"
    USER = "user"
    PROCESS = "process"
    FILE = "file"
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    EMAIL_ADDRESS = "email_address"
    CLOUD_RESOURCE = "cloud_resource"
    REGISTRY_KEY = "registry_key"
    SERVICE = "service"


class EntityRole(StrEnum):
    ACTOR = "actor"
    TARGET = "target"
    SOURCE = "source"
    DESTINATION = "destination"
    HOST = "host"
    PROCESS = "process"
    PARENT_PROCESS = "parent_process"
    FILE = "file"
    RELATED = "related"


class Criticality(StrEnum):
    TIER0 = "tier0"
    TIER1 = "tier1"
    TIER2 = "tier2"
    TIER3 = "tier3"
    UNKNOWN = "unknown"


class LogFormat(StrEnum):
    JSON = "json"
    SYSLOG = "syslog"
    CEF = "cef"
    LEEF = "leef"
    KV = "kv"
    CSV = "csv"
    TEXT = "text"


class EventCategory(StrEnum):
    API = "api"
    AUTHENTICATION = "authentication"
    CONFIGURATION = "configuration"
    DATABASE = "database"
    DRIVER = "driver"
    EMAIL = "email"
    FILE = "file"
    HOST = "host"
    IAM = "iam"
    INTRUSION_DETECTION = "intrusion_detection"
    LIBRARY = "library"
    MALWARE = "malware"
    NETWORK = "network"
    PACKAGE = "package"
    PROCESS = "process"
    REGISTRY = "registry"
    SESSION = "session"
    THREAT = "threat"
    VULNERABILITY = "vulnerability"
    WEB = "web"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class FingerprintLayer(StrEnum):
    ATOMIC = "atomic"
    BEHAVIOURAL = "behavioural"
    SEQUENCE = "sequence"
    STATISTICAL = "statistical"


class AnalystKind(StrEnum):
    DETERMINISTIC = "deterministic"
    AGENT = "agent"


class HuntLanguage(StrEnum):
    OPENSEARCH_DSL = "opensearch-dsl"
    PPL = "ppl"
    SIGMA = "sigma"


class ScenarioKind(StrEnum):
    ATTACK = "attack"
    BENIGN = "benign"
    MIXED = "mixed"
    ADVERSARIAL = "adversarial"


# -------------------------------------------------------------------------------------- models


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Producer(_Strict):
    component: NonEmptyStr
    version: NonEmptyStr


class Entity(_Strict):
    id: EntityId
    udm_version: UdmVersion
    type: EntityType
    key: NonEmptyStr
    display_name: str | None = None
    criticality: Criticality | None = None
    attributes: dict[str, Any] | None = None
    first_seen: Timestamp | None = None
    last_seen: Timestamp | None = None


class EntityLink(_Strict):
    ref: EntityId
    role: EntityRole


class LogSource(_Strict):
    type: Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+([._-][a-z0-9]+)*$")]
    vendor: str | None = None
    product: str | None = None
    index: NonEmptyStr
    document_id: NonEmptyStr


class LogEvent(_Strict):
    """A raw record as it arrived from a source. ``raw`` is hostile, opaque data."""

    id: LogId
    udm_version: UdmVersion
    origin: Origin
    source: LogSource
    received_at: Timestamp
    format: LogFormat
    raw: dict[str, Any] | str


class Triage(_Strict):
    severity: Severity
    reasons: tuple[str, ...]


class Event(_Strict):
    """A normalised event. ``attributes`` is attacker-controlled: treat it as data."""

    id: EventId
    udm_version: UdmVersion
    origin: Origin
    timestamp: Timestamp
    category: EventCategory
    action: NonEmptyStr
    outcome: Outcome
    entities: tuple[EntityLink, ...]
    attributes: dict[str, Any]
    source_log: LogId | None = None
    producer: Producer
    triage: Triage | None = None


class FingerprintRef(_Strict):
    id: Annotated[str, StringConstraints(pattern=r"^fp-[a-z0-9]+(-[a-z0-9]+)*$")]
    version: Annotated[int, Field(ge=1)]
    layer: FingerprintLayer


class Finding(_Strict):
    id: FindingId
    udm_version: UdmVersion
    fingerprint: FingerprintRef
    techniques: Annotated[tuple[TechniqueId, ...], Field(min_length=1)]
    confidence: Confidence
    severity: Severity
    event_refs: Annotated[tuple[EventId, ...], Field(min_length=1)]
    intel_refs: tuple[IndicatorId, ...] | None = None
    evidence: Annotated[tuple[str, ...], Field(min_length=1)]
    observed_at: Timestamp
    producer: Producer


class TechniqueStep(_Strict):
    technique: TechniqueId
    tactic: Tactic | None = None
    first_seen: Timestamp
    last_seen: Timestamp
    finding_refs: Annotated[tuple[FindingId, ...], Field(min_length=1)]


class Indicator(_Strict):
    id: IndicatorId
    udm_version: UdmVersion
    origin: Origin
    stix_id: Annotated[str, StringConstraints(pattern=r"^indicator--[0-9a-f-]{36}$")] | None = None
    observable_type: EntityType
    value: NonEmptyStr
    techniques: tuple[TechniqueId, ...] | None = None
    valid_from: Timestamp
    valid_until: Timestamp | None = None
    confidence: Confidence
    tlp: Tlp
    source: NonEmptyStr
    labels: tuple[str, ...] | None = None


class Claim(_Strict):
    statement: NonEmptyStr
    evidence_refs: Annotated[tuple[EvidenceRef, ...], Field(min_length=1)]
    confidence: Confidence


class HuntQuery(_Strict):
    """Proposed only. Never executed automatically."""

    purpose: NonEmptyStr
    language: HuntLanguage
    query: dict[str, Any] | str
    expected_technique: TechniqueId | None = None


class Analyst(_Strict):
    kind: AnalystKind
    name: NonEmptyStr
    version: NonEmptyStr
    model: str | None = None


class AnalysisNote(_Strict):
    """Analysis-layer output. May raise severity or add context, never lower or remove."""

    id: AnalysisId
    udm_version: UdmVersion
    incident_ref: IncidentId
    analyst: Analyst
    created_at: Timestamp
    summary: NonEmptyStr
    claims: tuple[Claim, ...]
    severity_proposal: Severity | None = None
    technique_proposals: tuple[TechniqueId, ...] | None = None
    hunt_queries: tuple[HuntQuery, ...] | None = None


class Incident(_Strict):
    """Everything that makes up one piece of malicious activity; the bus payload.

    Shape is validated here; closure under reference is :func:`integrity.check_integrity`.
    Severity is any level so that a below-high incident still parses and is then rejected
    explicitly by :func:`integrity.check_wire` with a reason.
    """

    id: IncidentId
    udm_version: UdmVersion
    origin: Origin
    title: NonEmptyStr
    severity: Severity
    triage_reasons: Annotated[tuple[str, ...], Field(min_length=1)]
    first_seen: Timestamp
    last_seen: Timestamp
    techniques: Annotated[tuple[TechniqueStep, ...], Field(min_length=1)]
    findings: Annotated[tuple[Finding, ...], Field(min_length=1)]
    events: Annotated[tuple[Event, ...], Field(min_length=1)]
    entities: tuple[Entity, ...]
    indicators: tuple[Indicator, ...]
    analysis: tuple[AnalysisNote, ...] | None = None
    producer: Producer
    tlp: Tlp


class ExpectedIncident(_Strict):
    label: NonEmptyStr
    min_severity: ForwardedSeverity
    techniques: Annotated[tuple[TechniqueId, ...], Field(min_length=1)]
    ordered: bool = False
    event_refs: tuple[EventId, ...] | None = None
    log_refs: tuple[LogId, ...] | None = None
    entity_refs: tuple[EntityId, ...] | None = None

    @model_validator(mode="after")
    def _event_or_log_refs(self) -> Self:
        if self.event_refs is None and self.log_refs is None:
            raise ValueError("expected incident needs event_refs or log_refs")
        return self


class ScenarioFiles(_Strict):
    logs: str | None = None
    events: str | None = None
    entities: str | None = None
    indicators: str | None = None

    @model_validator(mode="after")
    def _logs_or_events(self) -> Self:
        if self.logs is None and self.events is None:
            raise ValueError("scenario files need logs or events")
        return self


class Scenario(_Strict):
    """Ground truth for one synthetic dataset. Always ``origin: synthetic``."""

    id: ScenarioId
    udm_version: UdmVersion
    origin: Literal[Origin.SYNTHETIC]
    name: Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
    description: NonEmptyStr
    kind: ScenarioKind
    author: str | None = None
    attack_version: str | None = None
    files: ScenarioFiles
    expected_incidents: tuple[ExpectedIncident, ...]
    benign_event_refs: tuple[EventId, ...]


MODEL_BY_PREFIX: Final[dict[str, type[BaseModel]]] = {
    "log": LogEvent,
    "evt": Event,
    "ent": Entity,
    "fnd": Finding,
    "inc": Incident,
    "ana": AnalysisNote,
    "ind": Indicator,
    "scn": Scenario,
}
"""Top-level UDM type for each ID prefix, so a file's type can be inferred from its ``id``."""
