"""``sentinel-analysis``: run the agent network on the bus, or on one bundle file.

    sentinel-analysis serve [--model fake|configured]          # consume sentinel.incidents.analysis
    sentinel-analysis analyse-file BUNDLE.json [--model ...]    # print a summary (or --full)

``--model configured`` uses the provider in ``analysis/config/agents.yaml`` with the key read from
``--api-key-file`` and egress through ``--proxy-url`` (plan 0008 C11 moves both onto registered
flags). ``--model fake`` (the default) needs no network and no key. ``--config`` and
``--prompts`` move the configuration for an installed image. The bus connection is the registered
``RABBITMQ_*`` flags (plan 0008 C11 moves them onto ``sentinel-config``).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from sentinel_amqp.bridge import MAX_FILE_BYTES
from sentinel_analysis.config import ConfigError
from sentinel_analysis.orchestrator import Orchestrator
from sentinel_analysis.providers.base import ProviderError
from sentinel_analysis.providers.fake import Behaviour, FakeModel
from sentinel_analysis_service.loading import REPO_CONFIG, REPO_PROMPTS, load_config, load_prompts
from sentinel_udm import IncidentBundle, dump

if TYPE_CHECKING:
    from sentinel_analysis.config import AgentsConfig
    from sentinel_analysis.orchestrator import AnalysisResult
    from sentinel_analysis.providers.base import ModelClient

logger = logging.getLogger("sentinel_analysis_service")

RECONNECT_BACKOFF_SECS: Final = (1.0, 2.0, 5.0, 10.0, 30.0)


def build_client(args: argparse.Namespace, config: AgentsConfig) -> ModelClient:
    if args.model == "fake":
        return FakeModel(Behaviour(args.fake_behaviour))
    from sentinel_analysis_service.anthropic_client import AnthropicClient  # noqa: PLC0415

    if args.api_key_file is None:
        raise ProviderError("credentials_missing", "--model configured needs --api-key-file")
    key = AnthropicClient.read_key(args.api_key_file)
    return AnthropicClient.from_config(config.model, api_key=key, proxy_url=args.proxy_url)


def build_orchestrator(args: argparse.Namespace) -> Orchestrator:
    config = load_config(args.config)
    client = build_client(args, config)
    return Orchestrator(config, client, load_prompts(config, args.prompts))


def summary(result: AnalysisResult) -> dict[str, Any]:
    bundle = result.bundle
    return {
        "incident_id": bundle.id,
        "severity_id": bundle.incident.severity_id,
        "gate": {"run": result.gate.run, "reasons": list(result.gate.reasons)},
        "runs": [{"analyst": r.analyst, "outcome": str(r.outcome)} for r in result.runs],
        "notes": [n.id for n in bundle.analysis or ()],
        "calls": [
            {
                "analyst": c.analyst,
                "model": c.model,
                "input_tokens": c.input_tokens,
                "output_tokens": c.output_tokens,
                "latency_ms": round(c.latency_ms, 1),
                "error": c.error,
                "injection_observed": c.injection_observed,
            }
            for c in result.calls
        ],
    }


def analyse_file(args: argparse.Namespace) -> int:
    path = Path(args.bundle)
    if path.stat().st_size > MAX_FILE_BYTES:
        logger.error("%s is larger than %d bytes", path.name, MAX_FILE_BYTES)
        return 2
    orchestrator = build_orchestrator(args)
    bundle = IncidentBundle.model_validate_json(path.read_bytes())
    result = asyncio.run(orchestrator.analyse(bundle))
    out = dump(result.bundle) if args.full else summary(result)
    sys.stdout.write(json.dumps(out, indent=2) + "\n")
    return 0


def serve(args: argparse.Namespace) -> int:
    import pika.exceptions  # noqa: PLC0415 - file mode needs no broker

    from sentinel_amqp.connection import connect  # noqa: PLC0415
    from sentinel_amqp.consumer import consume, run_pumping  # noqa: PLC0415
    from sentinel_amqp.publisher import ConfirmPublisher  # noqa: PLC0415
    from sentinel_amqp.settings import AmqpSettings  # noqa: PLC0415
    from sentinel_analysis_service.service import (  # noqa: PLC0415
        AnalysisService,
        Handled,
        make_handler,
    )
    from sentinel_udm import bus  # noqa: PLC0415

    settings = AmqpSettings()  # RABBITMQ_* (plan 0008 C11 moves this onto sentinel-config)
    service = AnalysisService(build_orchestrator(args))
    attempt = 0
    try:
        while True:
            try:
                connection = connect(settings, connection_name="sentinel-analysis")
            except pika.exceptions.AMQPConnectionError:
                delay = RECONNECT_BACKOFF_SECS[min(attempt, len(RECONNECT_BACKOFF_SECS) - 1)]
                logger.warning("broker unreachable; retrying in %.0fs", delay)
                attempt += 1
                time.sleep(delay)
                continue
            attempt = 0

            def pump(work: Callable[[], Handled], c: Any = connection) -> Handled:  # noqa: ANN401
                return run_pumping(c, work)

            try:
                handler = make_handler(service, ConfirmPublisher(connection.channel()), pump=pump)
                settled = consume(
                    connection.channel(),
                    bus.INCIDENTS.queues[0].name,
                    handler,
                    max_messages=args.max_messages,
                    idle_timeout_secs=args.idle_timeout,
                )
            except (pika.exceptions.AMQPConnectionError, pika.exceptions.AMQPChannelError):
                logger.warning("broker connection lost; reconnecting (unacked work is redelivered)")
                continue
            finally:
                if connection.is_open:
                    connection.close()
            logger.info("analysis service stopped after %d messages", settled)
            return 0
    finally:
        service.close()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel-analysis", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("serve", "analyse-file"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--model", choices=["fake", "configured"], default="fake")
        cmd.add_argument(
            "--fake-behaviour", choices=[b.value for b in Behaviour], default="grounded"
        )
        cmd.add_argument("--config", type=Path, default=REPO_CONFIG)
        cmd.add_argument("--prompts", type=Path, default=REPO_PROMPTS)
        cmd.add_argument("--api-key-file", type=Path, default=None, help="--model configured")
        cmd.add_argument("--proxy-url", default=None, help="egress proxy for --model configured")
        if name == "serve":
            cmd.add_argument("--max-messages", type=int, default=None)
            cmd.add_argument("--idle-timeout", type=float, default=None)
        else:
            cmd.add_argument("bundle", type=Path)
            cmd.add_argument("--full", action="store_true", help="print the whole bundle")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(message)s")
    args = _parser().parse_args(argv)
    try:
        return serve(args) if args.command == "serve" else analyse_file(args)
    except (ConfigError, ProviderError) as exc:
        logger.error("cannot start: %s", exc)  # noqa: TRY400 - codes and names only
        return 2
