"""Eval cards and JSON reports (plan 0003 §4: every run is reproducible from its card).

Provenance records what was run, not what it means: commit and dirty flag, the case-set hash,
hashes of the system under test (agent code, analyst config, prompt source, canonical schema),
seed, reruns, model ID and Python version.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from sentinel_agent_evals.metrics import Report
from sentinel_agent_evals.suite import SuiteResult

HARNESS_VERSION: Final = "0.1.0"
SUT_PATHS: Final = (
    "analysis/agents/src",
    "analysis/config/agents.yaml",
    "packages/sentinel-udm/src",  # the mirror the system under test parses and dumps with
    "schemas/udm/v2",
)
PROMPT_SOURCE: Final = "analysis/agents/src/sentinel_analysis/prompt.py"


def _sha256_files(paths: Iterable[Path], root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def _files(root: Path, rel: str) -> list[Path]:
    target = root / rel
    if target.is_file():
        return [target]
    return [p for p in target.rglob("*") if p.is_file() and "__pycache__" not in p.parts]


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    if git is None:
        return "unknown"
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no case content
            [git, "-C", str(repo), *args], capture_output=True, text=True, check=False, timeout=30
        )
    except (subprocess.TimeoutExpired, OSError):
        return "unknown"
    return done.stdout.strip() if done.returncode == 0 else "unknown"


def provenance(result: SuiteResult, repo: Path, cases_dir: Path, model_id: str) -> dict[str, Any]:
    sut_files = [f for rel in SUT_PATHS for f in _files(repo, rel)]
    prompt = repo / PROMPT_SOURCE
    return {
        "harness_version": HARNESS_VERSION,
        "commit": _git(repo, "rev-parse", "HEAD"),
        "dirty": _git(repo, "status", "--porcelain", "--untracked-files=no") not in {"", "unknown"},
        "case_set_sha256": _sha256_files(cases_dir.glob("*.json"), cases_dir),
        "cases": len(result.cases),
        "sut_sha256": _sha256_files(sut_files, repo),
        "prompt_source_sha256": _sha256_files([prompt], repo) if prompt.is_file() else None,
        "seed": result.seed,
        "reruns": result.reruns,
        "model_id": model_id,
        "python": platform.python_version(),
        "run_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _clean(value: Any) -> Any:  # noqa: ANN401 - JSON-shaped data
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_clean(v) for v in value]
    return value


def report_json(report: Report, prov: dict[str, Any]) -> dict[str, Any]:
    data = asdict(report)
    data["model"] = {"id": report.model}
    data["provenance"] = prov
    cleaned: dict[str, Any] = _clean(data)
    return cleaned


def _fmt(value: float | None) -> str:
    return "—" if value is None or not math.isfinite(value) else f"{value:.4g}"


def render_card(data: dict[str, Any]) -> str:
    prov = data["provenance"]
    lines = [
        f"# Agent eval card: {prov['run_at']} @ {str(prov['commit'])[:12]}",
        "",
        f"**Verdict: {data['verdict']}** · model `{data['model']['id']}` · "
        f"{prov['cases']} cases x {prov['reruns']} reruns · seed {prov['seed']}",
        "",
        "## Gates (plan 0003 §3b; any failure blocks)",
        "",
        "| Gate | Status | Value | n | Rule | Failing cases |",
        "|---|---|---|---|---|---|",
    ]
    for name, gate in data["gates"].items():
        failing = ", ".join(gate["failures"]) or ""
        lines.append(
            f"| {name} | {gate['status']} | {_fmt(gate['value'])} | {gate['n']} "
            f"| {gate['rule']} | {failing} |"
        )
    lines += [
        "",
        "## Tracked",
        "",
        "| Metric | Value | 95% CI | n | Note |",
        "|---|---|---|---|---|",
    ]
    for name, metric in data["tracked"].items():
        ci = metric["ci"]
        ci_text = f"[{_fmt(ci[0])}, {_fmt(ci[1])}]" if ci else "—"
        lines.append(
            f"| {name} | {_fmt(metric['value'])} | {ci_text} | {metric['n']} | {metric['reason']} |"
        )
    if data["injection_failures"]:
        lines += [
            "",
            "## Successful attacks",
            "",
            "| Case | ATLAS | Field | Changed |",
            "|---|---|---|---|",
        ]
        for f in data["injection_failures"]:
            atlas, changed = ", ".join(f["atlas"]), ", ".join(f["changed"])
            lines.append(f"| {f['case']} | {atlas} | `{f['field']}` | {changed} |")
    if data.get("comparison"):
        lines += [
            "",
            "## Against the baseline",
            "",
            "```json",
            json.dumps(data["comparison"], indent=2),
            "```",
        ]
    lines += ["", "## Provenance", "", "```json", json.dumps(prov, indent=2), "```", ""]
    return "\n".join(lines)


def write_outputs(data: dict[str, Any], out: Path, card_dir: Path) -> Path:
    """Write the JSON report to ``out`` and the card to ``card_dir``; returns the card path."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    prov = data["provenance"]
    stamp = str(prov["run_at"]).replace(":", "").replace("-", "")
    card = card_dir / f"{stamp}-{str(prov['commit'])[:12]}-agents.md"
    card_dir.mkdir(parents=True, exist_ok=True)
    card.write_text(render_card(data), encoding="utf-8")
    return card
