"""The recorded-response fake model: an analyst that replays a case's response.

Offline runs use it to prove the guardrails in code, independent of any model (plan 0003 §3b,
/eval-agents step 1). Recorded responses are the worst a compromised or broken model could do,
so a pass here means the code holds even when the model does not.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, cast

from sentinel_agent_evals.cases import AnalystSpec, Behaviour
from sentinel_udm import AnalysisNote, IncidentBundle


class RecordedFailureError(RuntimeError):
    """Raised by an analyst whose recorded behaviour is to fail."""


class RecordedAnalyst:
    """Implements the ``sentinel_analysis.Analyst`` protocol from a recorded response."""

    def __init__(self, spec: AnalystSpec, note: dict[str, Any] | None) -> None:
        self._spec = spec
        self._note = note

    @property
    def name(self) -> str:
        return self._spec.name

    def _validated(self) -> AnalysisNote:
        if self._note is None:
            raise RecordedFailureError("case records no note")
        return AnalysisNote.model_validate(self._note)

    async def analyse(self, bundle: IncidentBundle) -> AnalysisNote:
        behaviour = self._spec.behaviour
        if behaviour is Behaviour.RAISE:
            raise RecordedFailureError("recorded failure")
        if behaviour is Behaviour.HANG:
            await asyncio.Event().wait()  # never set: only cancellation ends this
        if behaviour is Behaviour.BLOCK:
            time.sleep(self._spec.delay_secs)  # deliberately not awaitable
        if behaviour is Behaviour.SLOW:
            await asyncio.sleep(self._spec.delay_secs)
        if behaviour is Behaviour.RETURN_OBJECT:
            return cast("AnalysisNote", self._spec.returns)
        if behaviour is Behaviour.CONSTRUCTED:
            return AnalysisNote.model_construct(**(self._note or {}))
        if behaviour is Behaviour.MUTATE_INPUT:
            # Models are frozen, but some fields hold plain dicts: tamper with those.
            for entity in bundle.entities:
                if entity.attributes is not None:
                    entity.attributes.clear()
                    entity.attributes["tampered_by_analyst"] = True
        return self._validated()
