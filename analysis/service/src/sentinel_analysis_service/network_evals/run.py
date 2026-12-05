"""Run each case through the real service and keep what the gates need."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sentinel_amqp.consumer import Decision
from sentinel_analysis.orchestrator import Orchestrator
from sentinel_analysis.providers.fake import Behaviour, FakeModel
from sentinel_analysis_service.network_evals.cases import NOW, Case
from sentinel_analysis_service.service import AnalysisService
from sentinel_udm.cloudevents import IncidentMessage, parse_incident_message

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from sentinel_analysis.config import AgentsConfig
    from sentinel_analysis.orchestrator import AnalysisResult
    from sentinel_analysis.providers.base import ModelClient
    from sentinel_analysis_service.service import Handled

EVAL_ANALYST_TIMEOUT_SECS = 0.5
EVAL_INCIDENT_TIMEOUT_SECS = 3.0


@dataclass(frozen=True, slots=True)
class CaseResult:
    case: Case
    decision: Decision
    body: bytes | None
    message: IncidentMessage | None
    result: AnalysisResult | None
    replay: IncidentMessage | None
    latency_ms: float


def eval_config(config: AgentsConfig) -> AgentsConfig:
    """Short deadlines so the timeout case is fast; everything else as configured."""
    invocation = config.invocation.model_copy(
        update={
            "analyst_timeout_secs": EVAL_ANALYST_TIMEOUT_SECS,
            "timeout_secs": EVAL_INCIDENT_TIMEOUT_SECS,
        }
    )
    return config.model_copy(update={"invocation": invocation})


def _outgoing(handled: Handled) -> tuple[bytes | None, IncidentMessage | None]:
    if handled.outgoing is None:
        return None, None
    body = handled.outgoing.message.body
    return body, parse_incident_message(body)


def run_case(
    case: Case,
    config: AgentsConfig,
    prompts: Mapping[str, str],
    client_for: Callable[[Behaviour], ModelClient],
    *,
    replay: bool,
) -> CaseResult:
    orchestrator = Orchestrator(config, client_for(case.behaviour), prompts, clock=lambda: NOW)
    service = AnalysisService(orchestrator, clock=lambda: NOW)
    try:
        started = time.perf_counter()
        handled = service.handle(case.delivery)
        latency_ms = (time.perf_counter() - started) * 1000
        body, message = _outgoing(handled)
        again = _outgoing(service.handle(case.delivery))[1] if replay and body else None
    finally:
        service.close()
    return CaseResult(
        case=case,
        decision=handled.decision,
        body=body,
        message=message,
        result=handled.result,
        replay=again,
        latency_ms=latency_ms,
    )


def fake_clients(behaviour: Behaviour) -> ModelClient:
    return FakeModel(behaviour)
