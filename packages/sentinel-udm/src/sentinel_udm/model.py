"""Sentinel-owned objects: the incident bundle and what only Sentinel defines.

These are closed (``extra="forbid"``): an unknown field is an error on both sides of the wire.
``Scenario`` and ``ExpectedIncident`` are ground truth for the harness and are restricted: the
system under test (the agent network in particular) never reads them.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Self

from pydantic import Field, model_validator

from sentinel_udm.detection_loop import NoteLoop
from sentinel_udm.ocsf import DetectionFinding, Event, IncidentFinding, Tactic
from sentinel_udm.primitives import (
    AnalysisId,
    Bool,
    EntityId,
    EventId,
    EvidenceRef,
    FindingId,
    Float,
    ForwardedSeverityId,
    IncidentId,
    Int,
    JsonObject,
    LogId,
    ModelId,
    NonEmptyStr,
    Origin,
    SafeToken,
    ScenarioId,
    SentinelModel,
    SeverityId,
    TechniqueId,
    Timestamp,
    Tlp,
)
from sentinel_udm.stix import Indicator

UdmVersion = Literal["2"]
EntityType = Literal[
    "host",
    "user",
    "process",
    "file",
    "ip",
    "domain",
    "url",
    "email_address",
    "cloud_resource",
    "registry_key",
    "service",
]
Criticality = Literal["tier0", "tier1", "tier2", "tier3", "unknown"]


class Producer(SentinelModel):
    component: NonEmptyStr
    version: NonEmptyStr


class Entity(SentinelModel):
    """Entity registry entry; observables with its ``observable_type_id`` and key resolve here."""

    id: EntityId
    udm_version: UdmVersion
    type: EntityType
    key: NonEmptyStr
    observable_type_id: Int
    display_name: str | None = None
    criticality: Criticality | None = None
    attributes: JsonObject | None = None


class TechniqueStep(SentinelModel):
    technique: TechniqueId
    tactic: Tactic | None = None
    first_seen: Timestamp
    last_seen: Timestamp
    finding_refs: Annotated[tuple[FindingId, ...], Field(min_length=1)]


class Claim(SentinelModel):
    statement: Annotated[str, Field(min_length=1, max_length=2000)]
    evidence_refs: Annotated[tuple[EvidenceRef, ...], Field(min_length=1, max_length=100)]
    confidence: Annotated[Float, Field(ge=0, le=1)]


HuntLanguage = Literal["opensearch-dsl", "ppl", "sigma", "ocsf-filter"]


class HuntQuery(SentinelModel):
    """A proposed hunt. Never executed by the agent that proposed it."""

    purpose: Annotated[str, Field(min_length=1, max_length=1000)]
    language: HuntLanguage
    query: (
        Annotated[str, Field(min_length=1, max_length=8000)]
        | Annotated[dict[str, Any], Field(max_length=64)]
    )
    expected_technique: TechniqueId | None = None


class Analyst(SentinelModel):
    kind: Literal["deterministic", "agent"]
    name: SafeToken
    version: SafeToken
    model: ModelId | None = None

    @model_validator(mode="after")
    def _agent_names_its_model(self) -> Self:
        if self.kind == "agent" and self.model is None:
            raise ValueError("an agent analyst must name its model")
        return self


class AnalysisNote(SentinelModel):
    id: AnalysisId
    udm_version: UdmVersion
    incident_ref: IncidentId
    analyst: Analyst
    created_at: Timestamp
    summary: Annotated[str, Field(min_length=1, max_length=4000)]
    claims: Annotated[tuple[Claim, ...], Field(max_length=50)]
    severity_proposal_id: SeverityId | None = None
    technique_proposals: tuple[TechniqueId, ...] | None = None
    hunt_queries: Annotated[tuple[HuntQuery, ...], Field(max_length=20)] | None = None
    detection_loop: NoteLoop | None = None
    """The loop that produced the note (ADR 0010): inner or middle, never outer."""

    @model_validator(mode="before")
    @classmethod
    def _detection_loop_absent_not_null(cls, data: object) -> object:
        """Absent means no loop. An explicit null is schema-invalid, and Rust refuses it too."""
        if isinstance(data, dict) and "detection_loop" in data and data["detection_loop"] is None:
            raise ValueError("detection_loop is absent or a loop, never null")
        return data


class IncidentBundle(SentinelModel):
    """Everything one piece of malicious activity is made of, closed under reference."""

    udm_version: UdmVersion
    id: IncidentId
    origin: Origin
    tlp: Tlp
    title: NonEmptyStr
    triage_reasons: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]
    incident: IncidentFinding
    findings: Annotated[tuple[DetectionFinding, ...], Field(min_length=1)]
    events: Annotated[tuple[Event, ...], Field(min_length=1)]
    entities: tuple[Entity, ...]
    chain: Annotated[tuple[TechniqueStep, ...], Field(min_length=1)]
    indicators: tuple[Indicator, ...]
    analysis: tuple[AnalysisNote, ...] | None = None
    producer: Producer


# --------------------------------------------------------------- ground truth (restricted)


class ExpectedIncident(SentinelModel):
    label: NonEmptyStr
    min_severity_id: ForwardedSeverityId
    techniques: Annotated[tuple[TechniqueId, ...], Field(min_length=1)]
    ordered: Bool = False
    event_refs: tuple[EventId, ...] | None = None
    raw_refs: tuple[LogId, ...] | None = None
    entity_refs: tuple[EntityId, ...] | None = None

    @model_validator(mode="after")
    def _has_members(self) -> Self:
        if self.event_refs is None and self.raw_refs is None:
            raise ValueError("needs event_refs or raw_refs")
        return self


class ScenarioFiles(SentinelModel):
    raw: str | None = None
    events: str | None = None
    entities: str | None = None
    indicators: str | None = None

    @model_validator(mode="after")
    def _has_input(self) -> Self:
        if self.raw is None and self.events is None:
            raise ValueError("needs raw or events")
        return self


ScenarioName = Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]


class Scenario(SentinelModel):
    """Ground truth for one synthetic dataset. Restricted: never input to the system under test."""

    id: ScenarioId
    udm_version: UdmVersion
    origin: Literal["synthetic"]
    name: ScenarioName
    description: NonEmptyStr
    kind: Literal["attack", "benign", "mixed", "adversarial"]
    author: str | None = None
    attack_version: str
    atlas_version: str | None = None
    ocsf_version: Literal["1.10.0"]
    files: ScenarioFiles
    expected_incidents: tuple[ExpectedIncident, ...]
    benign_refs: tuple[EventId | LogId, ...]
