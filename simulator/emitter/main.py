"""Entry point: stream a deterministic synthetic enterprise, one simulated day at a time.

Benign telemetry only for now: the day generators cover people, service identities and endpoint
background traffic. The scenario layer (`emitter.schedule`) resolves the planted attacks from the
seed, but their emitters and the restricted ground-truth writer are not implemented yet, so this
command never writes labels.

The seed comes from `SENTINEL_SIM_SEED`; broker credentials from `SENTINEL_EMITTER_AMQP_URL`.
Neither is accepted on the command line, where `ps` and shell history would keep it.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from emitter import config, envelope
from emitter.clock.simulation_clock import SimulationClock
from emitter.config import BrokerSettings, SimulatorConfig
from emitter.generators import activity, services
from emitter.generators.base import Emission
from emitter.publishers import JsonlPublisher, Publisher, PublisherError, RabbitMqPublisher
from emitter.rng import derive
from emitter.world import World, build_world

LOG = logging.getLogger("emitter")

DEFAULT_CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
STDOUT = Path("-")
# Each simulated day owns a fixed block of document ids. A slice then reproduces the ids of the
# full run, and a re-delivery can never upsert one day's record over another's.
DAY_SEQUENCE_STRIDE = 1_000_000


class EmitterError(RuntimeError):
    """The configured run cannot be emitted as specified."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-emitter",
        description="Emit deterministic synthetic telemetry as CloudEvents.",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=DEFAULT_CONFIG_DIR,
        metavar="DIR",
        help="directory holding organisation.yaml, generation.yaml and scenarios.yaml",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="PATH",
        help="NDJSON file, or - for stdout (the default unless --broker is set)",
    )
    parser.add_argument(
        "--broker",
        action="store_true",
        help="publish to RabbitMQ (SENTINEL_EMITTER_AMQP_URL) instead of NDJSON",
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=None,
        metavar="X",
        help="simulated seconds per wall second; default: emit as fast as the publisher accepts",
    )
    parser.add_argument(
        "--start-day",
        type=int,
        default=0,
        metavar="N",
        help="first simulated day offset (default: 0)",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        metavar="N",
        help="number of days to emit (default: the rest of the configured run)",
    )
    return parser


def day_windows(
    simulator: SimulatorConfig, start_day: int, days: int
) -> Iterator[tuple[int, datetime, datetime]]:
    """The UTC windows to generate: `days` consecutive 24-hour slices from `start_day`."""
    run_start = simulator.generation.start.astimezone(UTC)
    for offset in range(start_day, start_day + days):
        window_start = run_start + timedelta(days=offset)
        yield offset, window_start, window_start + timedelta(days=1)


def generate_day(
    simulator: SimulatorConfig, world: World, window_start: datetime, window_end: datetime
) -> list[Emission]:
    """Every benign record in the window, in time order, with a deterministic tie-break."""
    emissions = [
        *activity.human_day(simulator, world, window_start, window_end),
        *services.service_day(simulator, world, window_start, window_end),
        *services.background_day(simulator, world, window_start, window_end),
    ]
    emissions.sort(key=Emission.sort_key)
    return emissions


def _deliveries(simulator: SimulatorConfig, sequence: int) -> int:
    """At-least-once delivery: a small, deterministic share of records is re-sent unchanged."""
    if simulator.generation.duplicate_rate == 0:
        return 1
    rng = derive(simulator.generation.seed, "delivery", sequence)
    return 2 if rng.random() < simulator.generation.duplicate_rate else 1


def _ingest_lag(simulator: SimulatorConfig, sequence: int) -> timedelta:
    """How late the sink receives the record, drawn once per record from the configured range."""
    low, high = simulator.generation.ingest_lag_seconds
    if high == 0:
        return timedelta(0)
    rng = derive(simulator.generation.seed, "ingest-lag", sequence)
    return timedelta(seconds=rng.uniform(low, high))


def emit(
    simulator: SimulatorConfig,
    world: World,
    publisher: Publisher,
    clock: SimulationClock,
    start_day: int,
    days: int,
) -> tuple[int, int]:
    """Generate and publish the run. Returns (unique records, deliveries)."""
    records = 0
    deliveries = 0
    for offset, window_start, window_end in day_windows(simulator, start_day, days):
        emissions = generate_day(simulator, world, window_start, window_end)
        if len(emissions) >= DAY_SEQUENCE_STRIDE:
            raise EmitterError(
                f"day {offset} emitted {len(emissions)} records, more than the "
                f"{DAY_SEQUENCE_STRIDE}-record id block; enlarge the stride or shorten the run"
            )
        sequence = offset * DAY_SEQUENCE_STRIDE
        for emission in emissions:
            event = envelope.build(
                simulation_id=simulator.generation.simulation_id,
                sequence=sequence,
                source_type=emission.source_type,
                time=emission.time,
                data=emission.data,
            )
            clock.wait_until(emission.time + _ingest_lag(simulator, sequence))
            for _ in range(_deliveries(simulator, sequence)):
                publisher.publish(event)
                deliveries += 1
            sequence += 1
            records += 1
        LOG.info(
            "day %d/%d: %d records",
            offset + 1,
            simulator.generation.duration_days,
            len(emissions),
        )
    return records, deliveries


def _publisher(args: argparse.Namespace) -> Publisher:
    if args.broker:
        return RabbitMqPublisher(BrokerSettings())
    output = args.output
    return JsonlPublisher(None if output in (None, STDOUT) else output)


def _checked(parser: argparse.ArgumentParser, args: argparse.Namespace, duration_days: int) -> int:
    """Validate the run selection and return the number of days to emit."""
    if args.broker and args.output is not None:
        parser.error("--broker and --output are mutually exclusive")
    if args.speed is not None and args.speed <= 0:
        parser.error("--speed must be positive")
    if args.start_day < 0 or args.start_day >= duration_days:
        parser.error(f"--start-day must be in [0, {duration_days - 1}]")
    days = duration_days - args.start_day if args.days is None else int(args.days)
    if days < 1 or args.start_day + days > duration_days:
        parser.error(f"--days must leave the run inside its {duration_days} configured day(s)")
    return days


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        simulator = config.load(args.config_dir)
    except config.ConfigError as error:
        LOG.error("%s", error)  # noqa: TRY400 - the message says what to fix; no traceback wanted
        return 2
    days = _checked(parser, args, simulator.generation.duration_days)
    world = build_world(simulator.organisation, simulator.generation.seed)
    if any(spec.enabled for spec in simulator.scenarios.scenarios):
        LOG.warning("scenario emitters are not implemented; emitting benign telemetry only")

    try:
        publisher = _publisher(args)
    except ValidationError:
        # Never echo the validation input: it can hold the broker URL and its credentials.
        LOG.error("SENTINEL_EMITTER_AMQP_URL is missing or invalid")  # noqa: TRY400
        return 2
    clock = SimulationClock(simulator.generation.start, speed=args.speed)
    try:
        records, deliveries = emit(simulator, world, publisher, clock, args.start_day, days)
    except EmitterError as error:
        LOG.error("%s", error)  # noqa: TRY400 - a configuration limit, not a stack trace
        return 2
    except PublisherError as error:
        LOG.error("%s", error)  # noqa: TRY400 - no traceback: the retry history is in the message
        return 1
    except KeyboardInterrupt:
        LOG.warning("interrupted after %d deliveries", publisher.count)
        return 130
    finally:
        publisher.close()
    LOG.info(
        "emitted %d records (%d deliveries) over %d day(s) from %s",
        records,
        deliveries,
        days,
        simulator.generation.start.date().isoformat(),
    )
    return 0
