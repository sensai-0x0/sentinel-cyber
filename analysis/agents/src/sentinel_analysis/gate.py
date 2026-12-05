"""When analysts run: the deterministic ``run_when`` triggers (any one suffices)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from sentinel_analysis.config import SEVERITY_IDS
from sentinel_udm.primitives import severity_rank

if TYPE_CHECKING:
    from sentinel_analysis.config import RunWhen
    from sentinel_udm import IncidentBundle


@dataclass(frozen=True, slots=True)
class GateDecision:
    run: bool
    reasons: tuple[str, ...]


def distinct_tactics(bundle: IncidentBundle) -> int:
    return len({step.tactic.uid for step in bundle.chain if step.tactic is not None})


def evaluate(bundle: IncidentBundle, triggers: tuple[RunWhen, ...]) -> GateDecision:
    """Which triggers fire. Reasons name the trigger and a count, never content."""
    severity = severity_rank(bundle.incident.severity_id)
    tactics = distinct_tactics(bundle)
    findings = len(bundle.findings)
    reasons: list[str] = []
    for trigger in triggers:
        if trigger.severity_at_least and severity >= SEVERITY_IDS[trigger.severity_at_least]:
            reasons.append(f"severity_at_least {trigger.severity_at_least}")
        if trigger.distinct_tactics_at_least and tactics >= trigger.distinct_tactics_at_least:
            reasons.append(f"distinct_tactics {tactics} >= {trigger.distinct_tactics_at_least}")
        if trigger.findings_at_least and findings >= trigger.findings_at_least:
            reasons.append(f"findings {findings} >= {trigger.findings_at_least}")
    return GateDecision(run=bool(reasons), reasons=tuple(reasons))
