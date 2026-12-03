"""Run one analyst on one incident bundle, failing open (ADR 0004).

:func:`run_analyst` never raises because of the analyst and never delays an incident past
``timeout``. On timeout, error or a guardrail rejection the bundle passes through **unchanged**
and one log line says why. The line carries the analyst name (configuration), the incident ID,
an outcome and an error *type* or rejection code. It never carries event content, model output or
exception messages, because those can echo attacker-controlled text.

Analysts are coroutines: a provider call must be awaitable so the timeout can cancel it.
Each run gets its own deep copy of the bundle, so an analyst cannot alter the bundle that passes
through, and analysts keep no state between incidents.
"""

from __future__ import annotations

import asyncio
import logging
import math
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol

from sentinel_analysis.guardrails import NoteRejectedError, apply_note
from sentinel_udm import AnalysisNote

if TYPE_CHECKING:
    from sentinel_udm import IncidentBundle

logger = logging.getLogger(__name__)


class Outcome(StrEnum):
    APPLIED = "applied"
    TIMEOUT = "timeout"
    ERROR = "error"
    REJECTED = "rejected"
    INVALID_TIMEOUT = "invalid_timeout"


class Analyst(Protocol):
    """Reads a bundle and returns one :class:`~sentinel_udm.AnalysisNote`. No side effects."""

    @property
    def name(self) -> str:
        """The configured analyst name; the note's ``analyst.name`` must equal it."""
        ...

    async def analyse(self, bundle: IncidentBundle) -> AnalysisNote: ...


async def run_analyst(analyst: Analyst, bundle: IncidentBundle, timeout: float) -> IncidentBundle:
    """``bundle`` with the analyst's note applied, or ``bundle`` unchanged if anything fails."""
    if not (math.isfinite(timeout) and timeout > 0):
        _fail_open(analyst, bundle, Outcome.INVALID_TIMEOUT)
        return bundle
    try:
        async with asyncio.timeout(timeout):
            note = await analyst.analyse(bundle.model_copy(deep=True))
        result = apply_note(bundle, _own_note(analyst, note))
    except TimeoutError:
        _fail_open(analyst, bundle, Outcome.TIMEOUT)
    except NoteRejectedError as exc:
        _fail_open(analyst, bundle, Outcome.REJECTED, reject_code=exc.code)
    except Exception as exc:  # noqa: BLE001 - the fail-open boundary: any analyst failure passes through
        _fail_open(analyst, bundle, Outcome.ERROR, error_type=type(exc).__name__)
    else:
        logger.info(
            "analyst note applied",
            extra={
                "analyst": analyst.name,
                "incident_id": bundle.id,
                "outcome": str(Outcome.APPLIED),
                "note_id": result.analysis[-1].id if result.analysis else None,
            },
        )
        return result
    return bundle


def _own_note(analyst: Analyst, note: object) -> AnalysisNote:
    """``note`` if it is a validated note written under ``analyst``'s configured name."""
    if not isinstance(note, AnalysisNote):
        raise NoteRejectedError("not_an_analysis_note", "analyst returned another type")
    if note.analyst.name != analyst.name:
        raise NoteRejectedError("analyst_mismatch", f"note {note.id} names another analyst")
    return note


def _fail_open(
    analyst: Analyst,
    bundle: IncidentBundle,
    outcome: Outcome,
    *,
    reject_code: str | None = None,
    error_type: str | None = None,
) -> None:
    logger.warning(
        "analyst failed open; incident proceeds without its note",
        extra={
            "analyst": analyst.name,
            "incident_id": bundle.id,
            "outcome": str(outcome),
            "reject_code": reject_code,
            "error_type": error_type,
        },
    )
