"""The detection loops (ADR 0010): the time horizon a component serves.

A *stage* (S0-S3, ADR 0008) is a compute tier, chosen by cost. A *loop* is a feedback cycle,
named by its horizon and by what it may change. One loop uses several stages, and stage S2 serves
two loops. Values equal the schema's ``DetectionLoop`` enum and Rust
``sentinel_core::udm::DetectionLoop::as_str``.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

__all__ = ["DetectionLoop", "NoteLoop"]


class DetectionLoop(StrEnum):
    """The loop a component serves, innermost first (the schema's order)."""

    INNER = "inner"
    """Per event: stages S0, S1, and S2 on new incidents. Creates incidents and forwards them."""
    MIDDLE = "middle"
    """The recent past: correlation state and S2 chain reasoning. Adds evidence, raises severity."""
    OUTER = "outer"
    """Hours to days: S3 and intel feedback. Only proposes changes, each through its gate."""

    @property
    def may_annotate_incidents(self) -> bool:
        """Whether this loop may write an ``AnalysisNote``. The outer loop never does."""
        return self is not DetectionLoop.OUTER


NoteLoop = Literal[DetectionLoop.INNER, DetectionLoop.MIDDLE]
"""The loops that may produce an ``AnalysisNote`` (schema ``AnalysisNote.detection_loop``)."""
