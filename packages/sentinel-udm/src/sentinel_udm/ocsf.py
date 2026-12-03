"""OCSF 1.10.0 profile objects (``udm.schema.json`` ``#/$defs/ocsf.*``).

Every class here is a :class:`~sentinel_udm.primitives.StandardModel`: unknown OCSF attributes are
kept, not rejected. Field names, requiredness and enum values mirror the schema exactly;
``tests/test_drift.py`` fails if they diverge.

Events dispatch on ``class_uid`` (:data:`Event`). Detection findings (2004) and the incident
finding (2005) are separate types because they play different roles in the bundle.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from sentinel_udm.primitives import (
    Bool,
    EpochMillis,
    EventId,
    FindingId,
    IncidentId,
    Int,
    JsonObject,
    Labels,
    LogId,
    NonEmptyStr,
    SentinelSeverityId,
    SeverityId,
    StandardModel,
    StixIndicatorId,
    StrictIntCheck,
    TacticId,
    Timestamp,
    origin_of,
    strict_int,
)

OcsfVersion = Literal["1.10.0"]
Profile = Literal["cloud", "datetime", "host", "osint", "record_integrity", "security_control"]


class Product(StandardModel):
    name: str
    vendor_name: str
    version: str | None = None
    uid: str | None = None


class Metadata(StandardModel):
    version: OcsfVersion
    product: Product
    uid: NonEmptyStr
    original_event_uid: LogId | None = None
    event_code: str | None = None
    correlation_uid: str | None = None
    log_name: str | None = None
    log_provider: str | None = None
    labels: Labels
    profiles: tuple[Profile, ...] | None = None
    processed_time: EpochMillis | None = None
    logged_time: EpochMillis | None = None

    @property
    def origin(self) -> str | None:
        """The origin named by the ``origin:*`` label."""
        return origin_of(self.labels)


class EventMetadata(Metadata):
    """An event's metadata: ``uid`` is an event ID (``evt--``)."""

    uid: EventId


class FindingMetadata(Metadata):
    """A detection finding's metadata: ``uid`` is a finding ID (``fnd--``)."""

    uid: FindingId


class IncidentMetadata(Metadata):
    """The incident finding's metadata: ``uid`` is an incident ID (``inc--``)."""

    uid: IncidentId


class Os(StandardModel):
    name: str
    type_id: Int
    version: str | None = None


class Device(StandardModel):
    type_id: Annotated[
        Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99], StrictIntCheck
    ]
    type: str | None = None
    hostname: str | None = None
    name: str | None = None
    uid: str | None = None
    ip: str | None = None
    domain: str | None = None
    os: Os | None = None


class User(StandardModel):
    name: str | None = None
    domain: str | None = None
    uid: str | None = None
    display_name: str | None = None
    type_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    type: str | None = None


class Fingerprint(StandardModel):
    algorithm_id: Int
    algorithm: str | None = None
    value: NonEmptyStr


class File(StandardModel):
    name: str
    path: str | None = None
    type_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 99], StrictIntCheck]
    type: str | None = None
    hashes: tuple[Fingerprint, ...] | None = None


class Process(StandardModel):
    pid: Int | None = None
    uid: str | None = None
    name: str | None = None
    cmd_line: str | None = None
    created_time: EpochMillis | None = None
    file: File | None = None
    user: User | None = None
    parent_process: Process | None = None


class Actor(StandardModel):
    user: User | None = None
    process: Process | None = None


class NetworkEndpoint(StandardModel):
    ip: str | None = None
    port: Annotated[int, Field(strict=True, ge=0, le=65535)] | None = None
    hostname: str | None = None
    uid: str | None = None
    domain: str | None = None


class ConnectionInfo(StandardModel):
    protocol_name: str | None = None
    protocol_num: Int | None = None
    direction_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    direction: str | None = None


class Observable(StandardModel):
    """Sentinel profile: ``value`` is the normalised entity key, so it resolves to an Entity."""

    name: NonEmptyStr
    type_id: Int
    type: str | None = None
    value: NonEmptyStr


class Tactic(StandardModel):
    uid: TacticId
    name: str | None = None
    src_url: str | None = None


class Technique(StandardModel):
    uid: Annotated[str, Field(pattern=r"^(AML\.)?T[0-9]{4}$")]
    name: str | None = None
    src_url: str | None = None


class SubTechnique(StandardModel):
    uid: Annotated[str, Field(pattern=r"^(AML\.)?T[0-9]{4}\.[0-9]{3}$")]
    name: str | None = None
    src_url: str | None = None


class Mitigation(StandardModel):
    """A MITRE ATT&CK (``M1040``) or ATLAS (``AML.M0020``) mitigation."""

    uid: Annotated[str, Field(pattern=r"^(AML\.)?M[0-9]{4}$")]
    name: str | None = None
    src_url: str | None = None


class Attack(StandardModel):
    """An ATT&CK or ATLAS mapping. ``version``: the matrix release (ATT&CK 20.1, ATLAS 2026.11)."""

    tactic: Tactic | None = None
    tactics: tuple[Tactic, ...] | None = None
    technique: Technique
    sub_technique: SubTechnique | None = None
    mitigation: Mitigation | None = None
    version: str

    @property
    def technique_id(self) -> str:
        """``sub_technique.uid`` if present, else ``technique.uid`` (plan 0002)."""
        return self.sub_technique.uid if self.sub_technique is not None else self.technique.uid


class Analytic(StandardModel):
    """Sentinel profile: ``uid`` = fingerprint ID, ``version`` = fingerprint version."""

    uid: Annotated[str, Field(pattern=r"^fp-[a-z0-9]+(-[a-z0-9]+)*$")]
    name: str | None = None
    type_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 99], StrictIntCheck]
    type: str | None = None
    version: str | None = None


class RelatedEvent(StandardModel):
    uid: EventId
    type_uid: Int
    type_id: Annotated[Literal[1, 2, 3], StrictIntCheck] | None = None
    severity_id: SeverityId | None = None
    attacks: tuple[Attack, ...] | None = None


class FindingInfo(StandardModel):
    uid: FindingId
    title: NonEmptyStr
    desc: str | None = None
    analytic: Analytic | None = None
    attacks: tuple[Attack, ...] | None = None
    related_events: tuple[RelatedEvent, ...] | None = None
    types: tuple[str, ...] | None = None
    created_time: EpochMillis | None = None
    first_seen_time: EpochMillis | None = None
    last_seen_time: EpochMillis | None = None


class DetectionFindingInfo(FindingInfo):
    """A detection finding's ``finding_info``: analytic, attacks and related events are required."""

    analytic: Analytic
    attacks: Annotated[tuple[Attack, ...], Field(min_length=1)]
    related_events: Annotated[tuple[RelatedEvent, ...], Field(min_length=1)]


class Osint(StandardModel):
    """Sentinel profile: ``uid`` = the STIX indicator ID that matched."""

    uid: StixIndicatorId
    type_id: Annotated[
        Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 99], StrictIntCheck
    ]
    type: str | None = None
    value: NonEmptyStr
    confidence_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck] | None = None
    tlp: str | None = None
    src_url: str | None = None


class WinService(StandardModel):
    name: str
    cmd_line: str | None = None
    service_start_type_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 99], StrictIntCheck] | None = None
    service_type_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    service_start_name: str | None = None


# ----------------------------------------------------------------------------------- base event


class BaseEvent(StandardModel):
    """OCSF ``base_event`` with the Sentinel profile (observables and metadata.uid/labels)."""

    class_uid: Int
    class_name: str | None = None
    category_uid: Int
    category_name: str | None = None
    activity_id: Int
    activity_name: str | None = None
    type_uid: Int
    type_name: str | None = None
    time: EpochMillis
    time_dt: Timestamp | None = None
    start_time: EpochMillis | None = None
    end_time: EpochMillis | None = None
    severity_id: SeverityId
    severity: str | None = None
    status_id: Int | None = None
    status: str | None = None
    message: str | None = None
    metadata: Metadata
    observables: tuple[Observable, ...]
    device: Device | None = None
    actor: Actor | None = None
    raw_data: str | None = None
    unmapped: JsonObject | None = None

    @model_validator(mode="before")
    @classmethod
    def _strict_class_uid(cls, data: object) -> object:
        # class_uid is the union discriminator, where pydantic allows no field validator; without
        # this a JSON 1007.0 or true would be coerced instead of rejected.
        if isinstance(data, dict) and "class_uid" in data:
            strict_int(data["class_uid"])
        return data

    @property
    def uid(self) -> str:
        """The deterministic Sentinel ID (``metadata.uid``)."""
        return self.metadata.uid

    @property
    def expected_type_uid(self) -> int:
        return self.class_uid * 100 + self.activity_id


class FileActivity(BaseEvent):
    class_uid: Literal[1001]
    metadata: EventMetadata
    category_uid: Annotated[Literal[1], StrictIntCheck]
    activity_id: Annotated[
        Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 99], StrictIntCheck
    ]
    file: File


class ProcessActivity(BaseEvent):
    class_uid: Literal[1007]
    metadata: EventMetadata
    category_uid: Annotated[Literal[1], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 99], StrictIntCheck]
    process: Process
    device: Device
    requested_permissions: Int | None = None
    actual_permissions: Int | None = None


class Authentication(BaseEvent):
    class_uid: Literal[3002]
    metadata: EventMetadata
    category_uid: Annotated[Literal[3], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 99], StrictIntCheck]
    user: User
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    logon_type_id: (
        Annotated[Literal[0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 99], StrictIntCheck] | None
    ) = None
    logon_type: str | None = None
    auth_protocol_id: (
        Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 99], StrictIntCheck] | None
    ) = None
    auth_protocol: str | None = None
    is_remote: Bool | None = None


class NetworkActivity(BaseEvent):
    class_uid: Literal[4001]
    metadata: EventMetadata
    category_uid: Annotated[Literal[4], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 99], StrictIntCheck]
    src_endpoint: NetworkEndpoint
    dst_endpoint: NetworkEndpoint
    connection_info: ConnectionInfo | None = None


class SmbActivity(BaseEvent):
    class_uid: Literal[4006]
    metadata: EventMetadata
    category_uid: Annotated[Literal[4], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 99], StrictIntCheck]
    share: str
    share_type_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck] | None = None
    share_type: str | None = None
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    file: File | None = None


class WindowsServiceActivity(BaseEvent):
    class_uid: Literal[201004]
    metadata: EventMetadata
    category_uid: Annotated[Literal[1], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 99], StrictIntCheck]
    win_service: WinService
    device: Device


Event = Annotated[
    FileActivity
    | ProcessActivity
    | Authentication
    | NetworkActivity
    | SmbActivity
    | WindowsServiceActivity,
    Field(discriminator="class_uid"),
]
"""Any supported normalised OCSF activity event (``#/$defs/ocsf.Event``), by ``class_uid``."""

EVENT_CLASSES: tuple[type[BaseEvent], ...] = (
    FileActivity,
    ProcessActivity,
    Authentication,
    NetworkActivity,
    SmbActivity,
    WindowsServiceActivity,
)


# ------------------------------------------------------------------------------------- findings


class DetectionFinding(BaseEvent):
    """OCSF 2004: one fingerprint matched one or more events."""

    class_uid: Literal[2004]
    metadata: FindingMetadata
    severity_id: SentinelSeverityId
    category_uid: Annotated[Literal[2], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck]
    finding_info: DetectionFindingInfo
    confidence_score: Annotated[int, Field(strict=True, ge=0, le=100)]
    confidence_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck] | None = None
    is_alert: Bool | None = None
    status_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 99], StrictIntCheck]
    evidences: tuple[JsonObject, ...] | None = None
    osint: tuple[Osint, ...] | None = None

    @property
    def techniques(self) -> tuple[str, ...]:
        """The finding's technique IDs, one per ``finding_info.attacks`` entry, de-duplicated."""
        return tuple(dict.fromkeys(a.technique_id for a in self.finding_info.attacks))


class IncidentFinding(BaseEvent):
    """OCSF 2005: the incident itself. Its members travel in the enclosing bundle."""

    class_uid: Literal[2005]
    metadata: IncidentMetadata
    severity_id: SentinelSeverityId
    category_uid: Annotated[Literal[2], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck]
    finding_info_list: Annotated[tuple[FindingInfo, ...], Field(min_length=1)]
    status_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 99], StrictIntCheck]
    priority_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    impact_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    verdict_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99], StrictIntCheck] | None = (
        None
    )
    confidence_score: Annotated[int, Field(strict=True, ge=0, le=100)] | None = None
    is_suspected_breach: Bool | None = None
    desc: NonEmptyStr
    attacks: tuple[Attack, ...] | None = None
    start_time: EpochMillis
    end_time: EpochMillis
