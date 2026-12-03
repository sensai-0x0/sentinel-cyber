"""STIX 2.1 objects in the Sentinel profile (``#/$defs/stix.*``).

:class:`Indicator` is open (further STIX properties survive a round trip). ``KillChainPhase`` is
closed because the schema closes it (``additionalProperties: false``).
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from sentinel_udm.primitives import (
    JsonObject,
    Labels,
    NonEmptyStr,
    SentinelModel,
    StandardModel,
    StixIndicatorId,
    Timestamp,
    origin_of,
)

IndicatorType = Literal[
    "anomalous-activity",
    "anonymization",
    "benign",
    "compromised",
    "malicious-activity",
    "attribution",
    "unknown",
]
PatternType = Literal["stix", "pcre", "sigma", "snort", "suricata", "yara"]
MarkingRef = Annotated[str, Field(pattern=r"^marking-definition--")]


class KillChainPhase(SentinelModel):
    kill_chain_name: str
    phase_name: str


class Indicator(StandardModel):
    """STIX 2.1 Indicator: deterministic ID, origin in ``labels``."""

    type: Literal["indicator"]
    spec_version: Literal["2.1"]
    id: StixIndicatorId
    created: Timestamp
    modified: Timestamp
    name: str | None = None
    description: str | None = None
    indicator_types: tuple[IndicatorType, ...] | None = None
    pattern: NonEmptyStr
    pattern_type: PatternType
    valid_from: Timestamp
    valid_until: Timestamp | None = None
    confidence: Annotated[int, Field(strict=True, ge=0, le=100)] | None = None
    labels: Labels
    kill_chain_phases: tuple[KillChainPhase, ...] | None = None
    external_references: tuple[JsonObject, ...] | None = None
    object_marking_refs: tuple[MarkingRef, ...] | None = None
    created_by_ref: str | None = None

    @property
    def origin(self) -> str | None:
        """The origin named by the ``origin:*`` label."""
        return origin_of(self.labels)
