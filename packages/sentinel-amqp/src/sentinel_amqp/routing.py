"""Severity to routing key, and deterministic trace context for a bundle."""

from __future__ import annotations

from typing import TYPE_CHECKING

from sentinel_udm import bus
from sentinel_udm.ids import span_id, trace_id
from sentinel_udm.primitives import SEVERITY_NAMES

if TYPE_CHECKING:
    from sentinel_udm import IncidentBundle


def routing_key(stage: bus.Stage, severity_id: int) -> str | None:
    """``incident.<severity>`` for Medium, High and Critical; ``None`` below (not routed)."""
    name = SEVERITY_NAMES.get(severity_id, "").lower()
    return stage.routing_keys.get(name)


def traceparent_for(bundle: IncidentBundle) -> str:
    """A W3C ``traceparent`` derived from the incident ID: replays trace the same."""
    return f"00-{trace_id(bundle.id)}-{span_id(bundle.id)}-01"
