"""Resolve the secret scenario plan from the seed.

The committed `scenarios.yaml` says only where each scenario *may* fall (a day range and a local
time window). The exact start and the malicious indicator are drawn here from the secret seed, so
the plan, and therefore the ground truth, exists only where the seed is known: the simulator and
the restricted ground-truth volume. Nothing in this module's output may reach the bus.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta

from emitter.config import ScenarioName, ScenarioSpec, SimulatorConfig
from emitter.rng import derive

# RFC 5737 TEST-NET-2; .0 and .255 are skipped so the indicator is always a host address.
_INDICATOR_NET = "198.51.100"


@dataclass(frozen=True, slots=True)
class PlannedScenario:
    name: ScenarioName
    start: datetime  # UTC


@dataclass(frozen=True, slots=True)
class ScenarioPlan:
    """Label material. Write it only to the restricted ground-truth volume."""

    malicious_indicator: str
    scenarios: tuple[PlannedScenario, ...]


def _minutes(value: time) -> int:
    return value.hour * 60 + value.minute


# Day offsets count local calendar days from the start's local date, so a draw on day 0 can fall
# before the start instant (or a wrapped window past the end). Such draws are redrawn, which keeps
# the plan deterministic; a window that never fits the run is a configuration error.
_MAX_DRAWS = 1000


class ScheduleError(ValueError):
    """A scenario's window cannot be placed inside the run. The message never carries times."""


def _draw_start(config: SimulatorConfig, spec: ScenarioSpec) -> datetime:
    rng = derive(config.generation.seed, "schedule", spec.name.value)
    run_start = config.generation.start.astimezone(UTC)
    run_end = run_start + timedelta(days=config.generation.duration_days)
    for _ in range(_MAX_DRAWS):
        candidate = _draw_once(config, spec, rng)
        if run_start <= candidate < run_end:
            return candidate
    raise ScheduleError(f"{spec.name} has no slot inside the run; widen its days or window")


def _draw_once(config: SimulatorConfig, spec: ScenarioSpec, rng: random.Random) -> datetime:
    first, last = spec.days
    day = rng.randint(first, last)
    begin, end = (_minutes(t) for t in spec.window)
    span = (end - begin) % (24 * 60)  # a window like 22:00-03:00 wraps past midnight
    offset = rng.randrange(span)
    second = rng.randrange(60)
    zone = config.home_zone
    start_local = config.generation.start.astimezone(zone)
    midnight = datetime.combine(start_local.date(), time(0, 0), tzinfo=zone)
    local = midnight + timedelta(days=day, minutes=begin + offset, seconds=second)
    # Re-attach the zone after the arithmetic so DST changes on the day are respected.
    local = datetime.combine(local.date(), local.time(), tzinfo=zone)
    return local.astimezone(UTC)


def resolve(config: SimulatorConfig) -> ScenarioPlan:
    """The exact plan for this seed. Same seed and config give the same plan."""
    host = derive(config.generation.seed, "indicator").randint(1, 254)
    planned = tuple(
        sorted(
            (
                PlannedScenario(spec.name, _draw_start(config, spec))
                for spec in config.scenarios.scenarios
                if spec.enabled
            ),
            key=lambda p: (p.start, p.name.value),
        )
    )
    return ScenarioPlan(malicious_indicator=f"{_INDICATOR_NET}.{host}", scenarios=planned)
