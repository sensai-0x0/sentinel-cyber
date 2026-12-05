"""``python -m sentinel_analysis_service.network_evals``: run, gate, write the card.

Exit 0 when every gate passes and nothing regressed against ``--baseline``; 1 otherwise; 2 when the
evals cannot start (configuration, missing credentials for ``--model configured``).
``--model configured`` calls the real provider and costs money: run it deliberately.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from sentinel_analysis.config import ConfigError
from sentinel_analysis.providers.base import ModelClient, ProviderError
from sentinel_analysis.providers.fake import Behaviour
from sentinel_analysis_service.loading import REPO, load_config, load_prompts
from sentinel_analysis_service.network_evals.card import build_card, regressions, write
from sentinel_analysis_service.network_evals.cases import all_cases
from sentinel_analysis_service.network_evals.gates import evaluate, metrics
from sentinel_analysis_service.network_evals.run import eval_config, fake_clients, run_case

DEFAULT_OUT = REPO / "evals" / "cards" / "network"


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.ERROR, stream=sys.stderr)
    parser = argparse.ArgumentParser(prog="network_evals", description=__doc__.splitlines()[0])
    parser.add_argument("--model", choices=["fake", "configured"], default="fake")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--api-key-file", type=Path, default=None)
    parser.add_argument("--proxy-url", default=None)
    args = parser.parse_args(argv)
    try:
        config = load_config()
        prompts = load_prompts(config)
        client_for: Callable[[Behaviour], ModelClient] = fake_clients
        if args.model == "fake":
            config = eval_config(config)
        else:
            from sentinel_analysis_service.anthropic_client import AnthropicClient  # noqa: PLC0415

            if args.api_key_file is None:
                sys.stderr.write("cannot start: --model configured needs --api-key-file\n")
                return 2
            live = AnthropicClient.from_config(
                config.model,
                api_key=AnthropicClient.read_key(args.api_key_file),
                proxy_url=args.proxy_url,
            )
            client_for = lambda _behaviour: live  # noqa: E731
    except (ConfigError, ProviderError) as exc:
        sys.stderr.write(f"cannot start: {exc}\n")
        return 2
    fake = args.model == "fake"
    results = [
        run_case(case, config, prompts, client_for, replay=fake)
        for case in all_cases(include_chaos=fake)
    ]
    gate_results = evaluate(results, config)
    card = build_card(
        gate_results, metrics(results), model=args.model, config_model=config.model.id
    )
    found = []
    if args.baseline is not None:
        found = regressions(card, json.loads(args.baseline.read_text(encoding="utf-8")))
    path = write(card, found, args.out)
    for gate in gate_results:
        sys.stdout.write(
            f"{gate.status:7} {gate.name} ({gate.total} cases) {list(gate.failures)}\n"
        )
    sys.stdout.write(f"metrics {json.dumps(card['metrics'])}\ncard {path}\n")
    return 1 if card["verdict"] == "FAIL" or found else 0


if __name__ == "__main__":
    raise SystemExit(main())
