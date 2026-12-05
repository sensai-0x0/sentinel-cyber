from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sentinel_analysis.config import AgentsConfig
from sentinel_analysis.gate import GateDecision, distinct_tactics, evaluate
from sentinel_udm import IncidentBundle
from sentinel_udm.primitives import SEVERITY_NAMES


def _rated(raw: dict[str, Any], severity: int, findings: int | None = None) -> IncidentBundle:
    for finding in raw["findings"]:
        finding["severity_id"] = min(finding["severity_id"], severity)
        finding["severity"] = SEVERITY_NAMES[finding["severity_id"]]
    raw["incident"]["severity_id"] = severity
    raw["incident"]["severity"] = SEVERITY_NAMES[severity]
    if findings is not None:
        keep = {f["metadata"]["uid"] for f in raw["findings"][:findings]}
        raw["findings"] = raw["findings"][:findings]
        raw["chain"] = [s for s in raw["chain"] if set(s["finding_refs"]) <= keep]
    return IncidentBundle.model_validate(raw)


def test_every_trigger_fires_on_the_reference(
    bundle: IncidentBundle, repo_config: Callable[..., AgentsConfig]
) -> None:
    decision = evaluate(bundle, repo_config().invocation.run_when)
    assert decision.run
    assert len(decision.reasons) == 3
    assert distinct_tactics(bundle) == 4


def test_medium_with_many_findings_runs_on_findings_alone(
    bundle_raw: dict[str, Any], repo_config: Callable[..., AgentsConfig]
) -> None:
    decision = evaluate(_rated(bundle_raw, 3), repo_config().invocation.run_when)
    assert decision.run
    assert not any(r.startswith("severity") for r in decision.reasons)


def test_small_medium_incident_does_not_run(
    bundle_raw: dict[str, Any], repo_config: Callable[..., AgentsConfig]
) -> None:
    decision = evaluate(_rated(bundle_raw, 3, findings=1), repo_config().invocation.run_when)
    assert decision == GateDecision(run=False, reasons=())
