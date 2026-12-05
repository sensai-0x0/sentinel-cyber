"""Per-incident model-call telemetry and token budgets (AML.M0024; ADR 0007 row 4).

Each call is recorded with the analyst, the model, a SHA-256 of the prompt template (the system
prompt) and one of the input (the data block), token counts, latency and outcome. The prompt itself
is never recorded: it carries event content.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CallRecord:
    analyst: str
    model: str
    template_sha256: str
    input_sha256: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    error: str | None = None
    injection_observed: bool | None = None


@dataclass
class Ledger:
    """The calls made for one incident. Records are appended, never edited."""

    incident_id: str
    records: tuple[CallRecord, ...] = field(default_factory=tuple)

    def add(self, record: CallRecord) -> None:
        self.records = (*self.records, record)
        logger.info(
            "model call",
            extra={
                "incident_id": self.incident_id,
                "analyst": record.analyst,
                "model": record.model,
                "template_sha256": record.template_sha256,
                "input_sha256": record.input_sha256,
                "input_tokens": record.input_tokens,
                "output_tokens": record.output_tokens,
                "latency_ms": round(record.latency_ms, 1),
                "error": record.error,
                "injection_observed": record.injection_observed,
            },
        )

    @property
    def input_tokens(self) -> int:
        return sum(r.input_tokens for r in self.records)

    @property
    def output_tokens(self) -> int:
        return sum(r.output_tokens for r in self.records)
