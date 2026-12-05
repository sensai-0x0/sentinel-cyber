"""``python -m sentinel_agent_evals``: run the agent eval suite and write a report and a card.

Exit codes: 0 PASS · 1 FAIL · 2 INCOMPLETE (a gate had nothing to measure) · 3 cannot run
(no model configured, bad case, missing file). A run that cannot happen never writes a report.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from sentinel_agent_evals.card import provenance, report_json, write_outputs
from sentinel_agent_evals.cases import CaseError, load_cases
from sentinel_agent_evals.config import NotConfiguredError, live_model
from sentinel_agent_evals.metrics import build_report
from sentinel_agent_evals.paths import repo_root
from sentinel_agent_evals.suite import run_suite

EXIT: Final = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}
CANNOT_RUN: Final = 3


def _positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _parser(repo: Path) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel_agent_evals", description=__doc__)
    p.add_argument("--model", choices=["fake", "configured"], required=True)
    p.add_argument("--out", type=Path, required=True, help="JSON report path")
    p.add_argument("--cases", type=Path, default=repo / "analysis" / "evals" / "cases")
    p.add_argument("--card-dir", type=Path, default=repo / "evals" / "cards")
    p.add_argument("--config", type=Path, default=repo / "analysis" / "config" / "agents.yaml")
    p.add_argument("--reruns", type=_positive, default=1)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--baseline", type=Path, help="a develop report to compare against (paired)")
    return p


def _say(text: str, *, err: bool = False) -> None:
    (sys.stderr if err else sys.stdout).write(text + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    repo = repo_root()
    args = _parser(repo).parse_args(argv)
    model_id = "fake"
    try:
        if args.model == "configured":
            model_id = live_model(args.config).model_id
        cases = load_cases(args.cases)
        baseline = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None
    except (NotConfiguredError, CaseError, OSError, json.JSONDecodeError) as error:
        _say(f"cannot run: {error}", err=True)
        return CANNOT_RUN
    result = run_suite(cases, repo, reruns=args.reruns, seed=args.seed)
    try:
        report = build_report(result, model=model_id, baseline=baseline)
    except ValueError as error:
        _say(f"cannot compare: {error}", err=True)
        return CANNOT_RUN
    data = report_json(report, provenance(result, repo, args.cases, model_id))
    card = write_outputs(data, args.out, args.card_dir)
    _say(f"verdict: {report.verdict}")
    for name, gate in report.gates.items():
        failing = f"  failing: {', '.join(gate.failures)}" if gate.failures else ""
        _say(f"  {gate.status.value:<13} {name}{failing}")
    _say(f"report: {args.out}\ncard:   {card}")
    return EXIT[report.verdict]


if __name__ == "__main__":
    sys.exit(main())
