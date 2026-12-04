"""OCSF 1.10.0 profile objects (``udm.schema.json`` ``#/$defs/ocsf.*``).

Every class here is a :class:`~sentinel_udm.primitives.StandardModel`: unknown OCSF attributes are
kept, not rejected. Field names, requiredness and enum values mirror the schema exactly;
``tests/test_drift.py`` fails if they diverge.

Events dispatch on ``class_uid`` (:data:`Event`). Detection findings (2004) and the incident
finding (2005) are separate types because they play different roles in the bundle.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, Strict, model_validator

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

Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
Count = Annotated[int, Strict(), Field(ge=0)]
"""A non-negative count: bytes, packets, a DNS TTL."""
StatusId = Annotated[Literal[0, 1, 2, 99], StrictIntCheck]
"""OCSF event ``status_id``: 0 Unknown, 1 Success, 2 Failure, 99 Other."""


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


class Session(StandardModel):
    """An authenticated session (Entra ID sign-in, database session)."""

    uid: str | None = None
    uid_alt: str | None = None
    issuer: str | None = None
    created_time: EpochMillis | None = None
    is_mfa: Bool | None = None
    is_remote: Bool | None = None


class Actor(StandardModel):
    user: User | None = None
    process: Process | None = None
    session: Session | None = None
    app_name: str | None = None


class Location(StandardModel):
    """Where an endpoint is, as far as the source knows."""

    city: str | None = None
    continent: str | None = None
    country: str | None = None
    region: str | None = None


class NetworkEndpoint(StandardModel):
    ip: str | None = None
    port: Port | None = None
    hostname: str | None = None
    uid: str | None = None
    domain: str | None = None
    location: Location | None = None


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


class Service(StandardModel):
    """The application or service an event concerns (Entra ID app, Azure resource provider)."""

    name: str | None = None
    uid: str | None = None
    version: str | None = None


UrlCategoryId = Annotated[
    Literal[
        0,
        1,
        3,
        4,
        5,
        6,
        7,
        9,
        11,
        14,
        15,
        16,
        17,
        18,
        20,
        21,
        22,
        23,
        24,
        25,
        26,
        27,
        29,
        30,
        31,
        32,
        33,
        34,
        35,
        36,
        37,
        38,
        40,
        43,
        44,
        45,
        46,
        47,
        49,
        50,
        51,
        52,
        53,
        54,
        55,
        56,
        57,
        58,
        59,
        60,
        61,
        63,
        64,
        65,
        66,
        67,
        68,
        71,
        83,
        84,
        85,
        86,
        87,
        88,
        89,
        90,
        92,
        93,
        95,
        96,
        97,
        98,
        99,
        101,
        102,
        103,
        106,
        107,
        108,
        109,
        110,
        111,
        112,
        113,
        114,
        118,
        121,
    ],
    StrictIntCheck,
]
"""OCSF ``url.category_ids``: the 87 URL category IDs of OCSF 1.10.0."""


class Url(StandardModel):
    """A URL. Attacker-controlled: never fetch, template or interpolate it."""

    url_string: str | None = None
    scheme: str | None = None
    hostname: str | None = None
    domain: str | None = None
    subdomain: str | None = None
    port: Port | None = None
    path: str | None = None
    query_string: str | None = None
    categories: tuple[str, ...] | None = None
    category_ids: tuple[UrlCategoryId, ...] | None = None


class HttpRequest(StandardModel):
    """``http_method`` is kept as the source sent it; ``activity_id`` carries the semantics."""

    http_method: str | None = None
    url: Url | None = None
    uid: str | None = None
    user_agent: str | None = None
    version: str | None = None
    referrer: str | None = None


class HttpResponse(StandardModel):
    code: Int
    status: str | None = None
    message: str | None = None
    content_type: str | None = None


class NetworkTraffic(StandardModel):
    bytes: Count | None = None
    bytes_in: Count | None = None
    bytes_out: Count | None = None
    packets: Count | None = None
    packets_in: Count | None = None
    packets_out: Count | None = None


class DnsQuery(StandardModel):
    """``hostname`` is the name queried: attacker-controlled. ``class_`` is OCSF ``class``."""

    hostname: str
    type: str | None = None
    class_: Annotated[str | None, Field(alias="class")] = None
    opcode_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 99], StrictIntCheck] | None = None
    opcode: str | None = None


class DnsAnswer(StandardModel):
    """``class_`` is OCSF ``class``."""

    rdata: str
    type: str | None = None
    class_: Annotated[str | None, Field(alias="class")] = None
    hostname: str | None = None
    ttl: Count | None = None


class Request(StandardModel):
    uid: str


class Response(StandardModel):
    code: Int | None = None
    error: str | None = None
    error_message: str | None = None
    message: str | None = None


class Api(StandardModel):
    """The operation an API Activity performed, verbatim."""

    operation: str
    version: str | None = None
    service: Service | None = None
    request: Request | None = None
    response: Response | None = None


class ResourceDetails(StandardModel):
    uid: str | None = None
    uid_alt: str | None = None
    name: str | None = None
    type: str | None = None
    hostname: str | None = None
    ip: str | None = None
    owner: User | None = None
    role_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    role: str | None = None


class Database(StandardModel):
    type_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 99], StrictIntCheck]
    type: str | None = None
    name: str | None = None
    uid: str | None = None


class Table(StandardModel):
    name: str | None = None
    uid: str | None = None


class QueryInfo(StandardModel):
    """``query_string`` is the statement, verbatim: never execute or interpolate it."""

    query_string: str
    name: str | None = None
    uid: str | None = None
    query_time: EpochMillis | None = None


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
    status_code: str | None = None
    status_detail: str | None = None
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
    status_id: StatusId | None = None
    is_mfa: Bool | None = None
    service: Service | None = None
    session: Session | None = None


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


class HttpActivity(BaseEvent):
    class_uid: Literal[4002]
    metadata: EventMetadata
    category_uid: Annotated[Literal[4], StrictIntCheck]
    activity_id: Annotated[
        Literal[
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
            17,
            18,
            19,
            20,
            21,
            22,
            23,
            24,
            25,
            26,
            27,
            28,
            29,
            30,
            31,
            32,
            33,
            34,
            35,
            36,
            37,
            38,
            39,
            40,
            99,
        ],
        StrictIntCheck,
    ]
    status_id: StatusId | None = None
    http_request: HttpRequest
    http_response: HttpResponse | None = None
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    connection_info: ConnectionInfo | None = None
    traffic: NetworkTraffic | None = None
    action_id: Annotated[Literal[0, 1, 2, 3, 4, 99], StrictIntCheck] | None = None
    action: str | None = None
    disposition_id: (
        Annotated[
            Literal[
                0,
                1,
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                11,
                12,
                13,
                14,
                15,
                16,
                17,
                18,
                19,
                20,
                21,
                22,
                23,
                24,
                25,
                26,
                27,
                99,
            ],
            StrictIntCheck,
        ]
        | None
    ) = None
    disposition: str | None = None


class DnsActivity(BaseEvent):
    class_uid: Literal[4003]
    metadata: EventMetadata
    category_uid: Annotated[Literal[4], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 6, 99], StrictIntCheck]
    status_id: StatusId | None = None
    query: DnsQuery
    answers: tuple[DnsAnswer, ...] | None = None
    rcode_id: (
        Annotated[
            Literal[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 99
            ],
            StrictIntCheck,
        ]
        | None
    ) = None
    rcode: str | None = None
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    connection_info: ConnectionInfo | None = None
    query_time: EpochMillis | None = None
    response_time: EpochMillis | None = None


class ApiActivity(BaseEvent):
    class_uid: Literal[6003]
    metadata: EventMetadata
    category_uid: Annotated[Literal[6], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 99], StrictIntCheck]
    status_id: StatusId | None = None
    actor: Actor
    api: Api
    resources: tuple[ResourceDetails, ...] | None = None
    src_endpoint: NetworkEndpoint
    dst_endpoint: NetworkEndpoint | None = None


class DatastoreActivity(BaseEvent):
    class_uid: Literal[6005]
    metadata: EventMetadata
    category_uid: Annotated[Literal[6], StrictIntCheck]
    activity_id: Annotated[Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99], StrictIntCheck]
    status_id: StatusId | None = None
    actor: Actor
    type_id: Annotated[Literal[0, 1, 2, 3, 99], StrictIntCheck] | None = None
    type: str | None = None
    database: Database | None = None
    table: Table | None = None
    query_info: QueryInfo | None = None
    src_endpoint: NetworkEndpoint
    dst_endpoint: NetworkEndpoint | None = None


class FileHostingActivity(BaseEvent):
    class_uid: Literal[6006]
    metadata: EventMetadata
    category_uid: Annotated[Literal[6], StrictIntCheck]
    activity_id: Annotated[
        Literal[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 99], StrictIntCheck
    ]
    status_id: StatusId | None = None
    actor: Actor
    file: File
    src_endpoint: NetworkEndpoint
    dst_endpoint: NetworkEndpoint | None = None


Event = Annotated[
    FileActivity
    | ProcessActivity
    | Authentication
    | NetworkActivity
    | SmbActivity
    | WindowsServiceActivity
    | HttpActivity
    | DnsActivity
    | ApiActivity
    | DatastoreActivity
    | FileHostingActivity,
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
    HttpActivity,
    DnsActivity,
    ApiActivity,
    DatastoreActivity,
    FileHostingActivity,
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
