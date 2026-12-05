"""Run one analyst on one incident bundle, failing open (ADR 0004).

:func:`run_analyst` never raises because of the analyst and never delays an incident past
``timeout``. On timeout, error or a guardrail rejection the bundle passes through **unchanged**
and one log line says why. The line carries the analyst name (configuration), the incident ID,
an outcome and an error *type* or rejection code. It never carries event content, model output or
exception messages, because those can echo attacker-controlled text.

The result must also fit a size budget (:data:`DEFAULT_MAX_BUNDLE_BYTES`, half the connector's
8 MiB message limit). A note that would push the serialised bundle over it is dropped, so an
analyst can never make an incident too large to publish.

Analysts are coroutines: a provider call must be awaitable so the timeout can cancel it.
Each run gets its own deep copy of the bundle, so an analyst cannot alter the bundle that passes
through, and analysts keep no state between incidents.
"""

from __future__ import annotations

import asyncio
import logging
import math
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Protocol

from sentinel_analysis.guardrails import NoteRejectedError, apply_note
from sentinel_udm import AnalysisNote, dumps

if TYPE_CHECKING:
    from sentinel_udm import IncidentBundle

logger = logging.getLogger(__name__)

DEFAULT_MAX_BUNDLE_BYTES: Final = 4 * 1024 * 1024


class Outcome(StrEnum):
    APPLIED = "applied"
    TIMEOUT = "timeout"
    ERROR = "error"
    REJECTED = "rejected"
    INVALID_TIMEOUT = "invalid_timeout"
    INVALID_BUDGET = "invalid_budget"
    SKIPPED_DEADLINE = "skipped_deadline"
    """Not run: the incident's analysis deadline had passed (set by the orchestrator)."""


class Analyst(Protocol):
    """Reads a bundle and returns one :class:`~sentinel_udm.AnalysisNote`. No side effects."""

    @property
    def name(self) -> str:
        """The configured analyst name; the note's ``analyst.name`` must equal it."""
        ...

    async def analyse(self, bundle: IncidentBundle) -> AnalysisNote: ...


async def run_analyst(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    *,
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
) -> IncidentBundle:
    """``bundle`` with the analyst's note applied, or ``bundle`` unchanged if anything fails."""
    result, _ = await run_analyst_detailed(
        analyst, bundle, timeout, max_bundle_bytes=max_bundle_bytes
    )
    return result


async def run_analyst_detailed(
    analyst: Analyst,
    bundle: IncidentBundle,
    timeout: float,
    *,
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
) -> tuple[IncidentBundle, Outcome]:
    """:func:`run_analyst`, also returning the :class:`Outcome` (for orchestration and evals)."""
    if not (math.isfinite(timeout) and timeout > 0):
        _fail_open(analyst, bundle, Outcome.INVALID_TIMEOUT)
        return bundle, Outcome.INVALID_TIMEOUT
    if max_bundle_bytes <= 0:
        _fail_open(analyst, bundle, Outcome.INVALID_BUDGET)
        return bundle, Outcome.INVALID_BUDGET
    try:
        async with asyncio.timeout(timeout):
            note = await analyst.analyse(bundle.model_copy(deep=True))
        result = _within_budget(apply_note(bundle, _own_note(analyst, note)), max_bundle_bytes)
    except TimeoutError:
        _fail_open(analyst, bundle, Outcome.TIMEOUT)
        return bundle, Outcome.TIMEOUT
    except NoteRejectedError as exc:
        _fail_open(analyst, bundle, Outcome.REJECTED, reject_code=exc.code)
        return bundle, Outcome.REJECTED
    except Exception as exc:  # noqa: BLE001 - the fail-open boundary: any analyst failure passes through
        _fail_open(analyst, bundle, Outcome.ERROR, error_type=type(exc).__name__)
        return bundle, Outcome.ERROR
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
        return result, Outcome.APPLIED


def _own_note(analyst: Analyst, note: object) -> AnalysisNote:
    """``note`` if it is a validated note written under ``analyst``'s configured name."""
    if not isinstance(note, AnalysisNote):
        raise NoteRejectedError("not_an_analysis_note", "analyst returned another type")
    if note.analyst.name != analyst.name:
        raise NoteRejectedError("analyst_mismatch", f"note {note.id} names another analyst")
    return note


def _within_budget(result: IncidentBundle, max_bundle_bytes: int) -> IncidentBundle:
    if len(dumps(result)) > max_bundle_bytes:
        raise NoteRejectedError(
            "bundle_over_budget",
            f"bundle {result.id} with the note exceeds {max_bundle_bytes} bytes",
        )
    return result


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
