"""Sentinel agent network (ADR 0004): analysts add AnalysisNotes to incident bundles.

Skeleton: guardrails, output hygiene, a fail-open runner and prompt hygiene. No model provider
is wired in yet; providers and model IDs will come from configuration
(``analysis/config/agents.yaml``).
"""

from __future__ import annotations

from sentinel_analysis.guardrails import NoteRejectedError, apply_note
from sentinel_analysis.prompt import data_block
from sentinel_analysis.runner import DEFAULT_MAX_BUNDLE_BYTES, Analyst, Outcome, run_analyst
from sentinel_analysis.sanitise import sanitise_text

__all__ = [
    "DEFAULT_MAX_BUNDLE_BYTES",
    "Analyst",
    "NoteRejectedError",
    "Outcome",
    "apply_note",
    "data_block",
    "run_analyst",
    "sanitise_text",
]
