"""`python -m sentinel_config check --service <service>` (ADR 0015 §8, §10 preflight).

Evaluates this process's environment for the service against the embedded registry, writes one
line per finding and a final config_hash line to stderr, the summary object as one JSON line to
stdout, and exits 0 or 78. Nothing it writes holds a value.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from sentinel_config import registry
from sentinel_config.evaluate import evaluate
from sentinel_config.files import OsOpener
from sentinel_config.snapshot import snapshot_from_process


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel_config",
        description="Check this environment against the Sentinel flag registry (ADR 0015).",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="evaluate the profile for one service")
    check.add_argument("--service", required=True, choices=sorted(registry.embedded().services))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = evaluate(args.service, snapshot_from_process(), OsOpener())
    for line in result.lines():
        sys.stderr.write(line + "\n")
    sys.stderr.write(
        f"config summary [config_hash] {result.config_hash} (exit {result.exit_code})\n"
    )
    sys.stdout.write(result.summary_json + "\n")
    return result.exit_code
