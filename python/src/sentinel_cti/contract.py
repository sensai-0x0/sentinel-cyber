"""Python mirror of the wire contract.

Source of truth is ``crates/sentinel-core/src/alert.rs``; the JSON Schema lives in
``schemas/triaged-alert.v1.schema.json``. Any change here must be made in all three places
and covered by the shared fixture in ``schemas/examples/``.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "1"


class Severity(StrEnum):
    """Severities that may appear on the wire. Lower severities never leave Rust."""

    HIGH = "high"
    CRITICAL = "critical"

    @property
    def opencti_incident_severity(self) -> str:
        """OpenCTI's ``incident_severity_ov`` vocabulary value."""
        return {Severity.HIGH: "high", Severity.CRITICAL: "critical"}[self]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FingerprintMatch(_Strict):
    fingerprint_id: str = Field(min_length=1)
    attack_technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str]

    @property
    def opencti_confidence(self) -> int:
        """OpenCTI expresses confidence as an integer 0-100."""
        return round(self.confidence * 100)


class TriagedAlert(_Strict):
    contract_version: Literal["1"]
    alert_id: str = Field(min_length=1)
    source_index: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    observed_at: datetime
    triaged_at: datetime
    severity: Severity
    triage_reasons: list[str] = Field(min_length=1)
    fingerprints: list[FingerprintMatch]
    event: dict[str, Any]
