"""The day generators produce deterministic, in-window, source-native records."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from emitter import config
from emitter.generators import activity, services
from emitter.generators.base import Emission
from emitter.world import World, build_world

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
# Test-only seed. It labels nothing that is ever evaluated.
SEED = 0x5EED_0000_0000_0003
START = datetime(2026, 12, 1, tzinfo=UTC)
END = START + timedelta(days=1)


def _world() -> tuple[config.SimulatorConfig, World]:
    cfg = config.load(CONFIG_DIR, environ={config.SEED_ENV: str(SEED)})
    return cfg, build_world(cfg.organisation, cfg.generation.seed)


def _assert_in_window(emissions: list[Emission], start: datetime, end: datetime) -> None:
    assert emissions
    assert all(start <= e.time < end for e in emissions)
    assert all(e.key and e.subject and e.source_type for e in emissions)


def test_human_day_is_deterministic_and_in_window() -> None:
    cfg, world = _world()
    first = activity.human_day(cfg, world, START, END)
    assert first == activity.human_day(cfg, world, START, END)
    _assert_in_window(first, START, END)


def test_service_day_is_deterministic_and_in_window() -> None:
    cfg, world = _world()
    first = services.service_day(cfg, world, START, END)
    assert first == services.service_day(cfg, world, START, END)
    _assert_in_window(first, START, END)


def test_background_day_is_deterministic_and_in_window() -> None:
    cfg, world = _world()
    first = services.background_day(cfg, world, START, END)
    assert first == services.background_day(cfg, world, START, END)
    _assert_in_window(first, START, END)


def test_humans_and_services_stay_separate() -> None:
    cfg, world = _world()

    def users(emissions: list[Emission]) -> set[str]:
        return {value for e in emissions for kind, value in e.entities if kind == "user"}

    human_users = users(activity.human_day(cfg, world, START, END))
    service_users = users(services.service_day(cfg, world, START, END))
    assert human_users
    assert service_users
    assert human_users.isdisjoint(service_users)
    assert all(upn.startswith("user_") for upn in human_users)
    assert all(upn.startswith("service_") for upn in service_users)
