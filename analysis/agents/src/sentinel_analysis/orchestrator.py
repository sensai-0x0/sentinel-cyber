"""The agent network for one incident: gate, then each configured analyst in order, fail open.

1. **Gate** (:mod:`sentinel_analysis.gate`): deterministic ``run_when`` triggers decide whether
   any analyst runs. An incident that does not qualify passes through untouched.
2. **Analysts**, in configuration order, each through
   :func:`~sentinel_analysis.runner.run_analyst_detailed`: a timeout per analyst, never past the
   incident's deadline; guardrails on every note; any failure leaves the bundle as it was.
3. **Budgets and telemetry**: one :class:`~sentinel_analysis.telemetry.Ledger` per incident
   records every model call and caps the incident's tokens.

The result is always a valid bundle at least as severe as the input, with every member kept.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sentinel_analysis.analysts.llm import analyst_factory
from sentinel_analysis.config import ConfigError
from sentinel_analysis.gate import GateDecision, evaluate
from sentinel_analysis.runner import DEFAULT_MAX_BUNDLE_BYTES, Outcome, run_analyst_detailed
from sentinel_analysis.telemetry import CallRecord, Ledger
from sentinel_udm import DetectionLoop

if TYPE_CHECKING:
    from collections.abc import Mapping

    from sentinel_analysis.config import AgentsConfig
    from sentinel_analysis.providers.base import ModelClient
    from sentinel_udm import IncidentBundle


@dataclass(frozen=True, slots=True)
class AnalystRun:
    analyst: str
    outcome: Outcome


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    bundle: IncidentBundle
    gate: GateDecision
    runs: tuple[AnalystRun, ...]
    calls: tuple[CallRecord, ...]

    @property
    def applied(self) -> int:
        return sum(run.outcome is Outcome.APPLIED for run in self.runs)


class Orchestrator:
    def __init__(
        self,
        config: AgentsConfig,
        client: ModelClient,
        prompts: Mapping[str, str],
        *,
        max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._config = config
        if missing := sorted(set(config.analysts) - set(prompts)):
            raise ConfigError(f"no prompt for analysts {', '.join(missing)}")
        self._make = analyst_factory(config, client, prompts, clock=clock)
        self._max_bundle_bytes = max_bundle_bytes

    @property
    def config(self) -> AgentsConfig:
        return self._config

    async def analyse(
        self, bundle: IncidentBundle, *, detection_loop: DetectionLoop = DetectionLoop.INNER
    ) -> AnalysisResult:
        """Analyse ``bundle`` in ``detection_loop`` (ADR 0010): the inner loop for a new incident
        from ``sentinel.incidents``, the middle loop for chain reasoning as members arrive."""
        gate = evaluate(bundle, self._config.invocation.run_when)
        if not gate.run:
            return AnalysisResult(bundle=bundle, gate=gate, runs=(), calls=())
        ledger = Ledger(incident_id=bundle.id)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._config.invocation.timeout_secs
        runs: list[AnalystRun] = []
        current = bundle
        for name in self._config.analysts:
            remaining = deadline - loop.time()
            if remaining <= 0:
                runs.append(AnalystRun(name, Outcome.SKIPPED_DEADLINE))
                continue
            timeout = min(self._config.invocation.analyst_timeout_secs, remaining)
            current, outcome = await run_analyst_detailed(
                self._make(name, ledger),
                current,
                timeout,
                detection_loop=detection_loop,
                max_bundle_bytes=self._max_bundle_bytes,
            )
            runs.append(AnalystRun(name, outcome))
        return AnalysisResult(bundle=current, gate=gate, runs=tuple(runs), calls=ledger.records)
