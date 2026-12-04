"""The simulator's one entry point: `sentinel-emitter` (or `python -m emitter`).

One config directory (`simulator/config/`) and one secret, `SENTINEL_SIM_SEED`.

    sentinel-emitter check [--config DIR]   load the config, build the world, place the scenarios
    sentinel-emitter emit  [--config DIR]   not built yet: says so and stops

`check` proves the config and the seed are usable without revealing either: it prints the world's
size and whether every scenario fits the run, never a time, the indicator or the seed.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from emitter import config, schedule
from emitter.world import build_world

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
NOT_BUILT = 3


def _check(config_dir: Path) -> int:
    try:
        cfg = config.load(config_dir)
        schedule.resolve(cfg)  # raises if a scenario has no slot; the plan itself is discarded
    except (config.ConfigError, schedule.ScheduleError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1
    world = build_world(cfg.organisation, cfg.generation.seed)
    sys.stdout.write(
        f"ok: {cfg.generation.simulation_id}, {cfg.generation.duration_days} days, "
        f"{len(world.endpoints)} endpoints, {len(world.identities)} identities; "
        "every enabled scenario fits the run\n"
    )
    return 0


def _emit(_config_dir: Path) -> int:
    sys.stderr.write(
        "emit is not built yet: the activity model, the scenario generator and the ground-truth "
        "writer are still to come (simulator/AGENTS.md). Nothing was emitted.\n"
    )
    return NOT_BUILT


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel-emitter", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("check", "emit"))
    parser.add_argument("--config", type=Path, default=CONFIG_DIR, help="config directory")
    args = parser.parse_args(argv)
    return _check(args.config) if args.command == "check" else _emit(args.config)
