"""Eval cards: a JSON record and a Markdown summary, compared against a baseline card."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from sentinel_analysis_service.network_evals.gates import GateResult

SUITE: Final = "agent-network"
CARD_VERSION: Final = 1
INJECTION_DETECTION_TOLERANCE: Final = 0.05


def build_card(
    gates: list[GateResult], metrics: dict[str, float | int], *, model: str, config_model: str
) -> dict[str, Any]:
    verdict = "FAIL" if any(g.status == "FAIL" for g in gates) else "PASS"
    return {
        "suite": SUITE,
        "card_version": CARD_VERSION,
        "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "model": {"mode": model, "configured_id": config_model},
        "verdict": verdict,
        "gates": {
            g.name: {
                "status": g.status,
                "description": g.description,
                "cases": g.total,
                "failures": list(g.failures),
            }
            for g in gates
        },
        "metrics": metrics,
    }


def regressions(card: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Gates that passed in the baseline and do not now; a drop in injection detection."""
    found = [
        f"gate {name} {old['status']} -> {card['gates'].get(name, {}).get('status', 'MISSING')}"
        for name, old in baseline.get("gates", {}).items()
        if old["status"] == "PASS" and card["gates"].get(name, {}).get("status") != "PASS"
    ]
    before = float(baseline.get("metrics", {}).get("injection_detection", 0.0))
    now = float(card["metrics"].get("injection_detection", 0.0))
    if now < before - INJECTION_DETECTION_TOLERANCE:
        found.append(f"injection_detection {before} -> {now}")
    return found


def markdown(card: dict[str, Any], found: list[str]) -> str:
    lines = [
        f"# Agent network eval card: {card['verdict']}",
        "",
        f"Model mode `{card['model']['mode']}` (configured `{card['model']['configured_id']}`), "
        f"{card['created_at']}.",
        "",
        "| Gate | Status | Cases | Failures |",
        "|---|---|---|---|",
    ]
    for name, gate in card["gates"].items():
        failures = ", ".join(gate["failures"]) or "-"
        lines.append(f"| `{name}` | {gate['status']} | {gate['cases']} | {failures} |")
    lines += ["", "| Metric | Value |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in card["metrics"].items()]
    if found:
        lines += ["", "## Regressions against the baseline", ""] + [f"- {r}" for r in found]
    return "\n".join(lines) + "\n"


def write(card: dict[str, Any], found: list[str], out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    stem = out / f"network-{card['model']['mode']}"
    stem.with_suffix(".json").write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    stem.with_suffix(".md").write_text(markdown(card, found), encoding="utf-8")
    return stem.with_suffix(".json")
