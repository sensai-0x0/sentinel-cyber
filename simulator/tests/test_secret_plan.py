"""The seed and the scenario plan are label material: never in a tracked file, never echoed."""

from __future__ import annotations

from datetime import time, timedelta
from pathlib import Path

import pytest
import yaml

from emitter import config, schedule

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
# Test-only seeds. They label nothing that is ever evaluated.
SEED_A = 0x5EED_0000_0000_0001
SEED_B = 0x5EED_0000_0000_0002


def _load(seed: int = SEED_A) -> config.SimulatorConfig:
    return config.load(CONFIG_DIR, environ={config.SEED_ENV: str(seed)})


def test_committed_config_carries_no_label_keys() -> None:
    for name in ("generation.yaml", "scenarios.yaml", "organisation.yaml"):
        loaded = yaml.safe_load((CONFIG_DIR / name).read_text(encoding="utf-8"))
        assert not config.LABEL_KEYS & loaded.keys(), name
    scenarios = yaml.safe_load((CONFIG_DIR / "scenarios.yaml").read_text(encoding="utf-8"))
    for spec in scenarios["scenarios"]:
        assert {"day", "at"}.isdisjoint(spec), spec["name"]


def test_seed_comes_from_the_environment() -> None:
    assert _load().generation.seed == SEED_A


def test_missing_seed_is_an_error() -> None:
    with pytest.raises(config.ConfigError, match=config.SEED_ENV):
        config.load(CONFIG_DIR, environ={})


def test_bad_seed_is_not_echoed() -> None:
    bad_value = "not-a-number-but-maybe-a-secret"
    with pytest.raises(config.ConfigError) as error:
        config.load(CONFIG_DIR, environ={config.SEED_ENV: bad_value})
    assert bad_value not in str(error.value)


@pytest.mark.parametrize("value", ["42017", str(1 << 64), str((1 << 128) + 12345)])
def test_out_of_range_seed_is_rejected_without_echo(value: str) -> None:
    with pytest.raises(config.ConfigError) as error:
        config.load(CONFIG_DIR, environ={config.SEED_ENV: value})
    assert value not in str(error.value)
    assert error.value.__cause__ is None


def test_seed_is_hidden_from_repr_and_dumps() -> None:
    cfg = _load()
    for text in (repr(cfg), str(cfg), cfg.model_dump_json(), str(cfg.model_dump())):
        assert str(SEED_A) not in text


def test_validation_errors_do_not_echo_the_seed(tmp_path: Path) -> None:
    for name in ("organisation.yaml", "scenarios.yaml"):
        (tmp_path / name).write_text((CONFIG_DIR / name).read_text(encoding="utf-8"))
    generation = (CONFIG_DIR / "generation.yaml").read_text(encoding="utf-8")
    (tmp_path / "generation.yaml").write_text(
        generation.replace("duration_days: 7", "duration_days: 1")
    )
    with pytest.raises(config.ConfigError) as error:
        config.load(tmp_path, environ={config.SEED_ENV: str(SEED_A)})
    assert "duration" in str(error.value) or "day" in str(error.value)
    assert str(SEED_A) not in str(error.value)


@pytest.mark.parametrize(
    ("days", "window"),
    [((1, 1), ("20:02", "23:00")), ((0, 6), ("20:02", "20:03")), ((0, 6), ("23:30", "00:30"))],
)
def test_narrow_scenario_spec_is_rejected(days: tuple[int, int], window: tuple[str, str]) -> None:
    with pytest.raises(ValueError, match="at least"):
        config.ScenarioSpec.model_validate(
            {"name": "t01-known-malicious-indicator", "days": days, "window": window}
        )


@pytest.mark.parametrize("key", sorted(config.LABEL_KEYS))
def test_label_key_in_a_config_file_is_rejected(tmp_path: Path, key: str) -> None:
    for name in ("organisation.yaml", "scenarios.yaml"):
        (tmp_path / name).write_text((CONFIG_DIR / name).read_text(encoding="utf-8"))
    generation = (CONFIG_DIR / "generation.yaml").read_text(encoding="utf-8")
    (tmp_path / "generation.yaml").write_text(f"{generation}\n{key}: 1\n")
    with pytest.raises(config.ConfigError, match=key):
        config.load(tmp_path, environ={config.SEED_ENV: str(SEED_A)})


def test_plan_is_deterministic_per_seed() -> None:
    assert schedule.resolve(_load(SEED_A)) == schedule.resolve(_load(SEED_A))
    assert schedule.resolve(_load(SEED_A)) != schedule.resolve(_load(SEED_B))


def test_plan_stays_inside_the_run_and_windows() -> None:
    for seed in range(config.MIN_SEED, config.MIN_SEED + 50):
        cfg = _load(seed)
        plan = schedule.resolve(cfg)
        start = cfg.generation.start
        end = start + timedelta(days=cfg.generation.duration_days)
        specs = {spec.name: spec for spec in cfg.scenarios.scenarios}
        assert len(plan.scenarios) == sum(spec.enabled for spec in specs.values())
        assert plan.malicious_indicator.startswith("198.51.100.")
        for planned in plan.scenarios:
            assert start <= planned.start < end
            local = planned.start.astimezone(cfg.home_zone).time()
            begin, finish = specs[planned.name].window
            inside = begin <= local < finish if begin < finish else not finish <= local < begin
            assert inside, planned.name


def test_impossible_window_is_reported_without_times() -> None:
    cfg = _load()
    first = cfg.scenarios.scenarios[0]
    # The run starts at 11:00 local on day 0; a 00:00-07:00 window on day 0 only can never fit.
    assert cfg.generation.start.astimezone(cfg.home_zone).time() > time(7, 0)
    early = first.model_copy(update={"days": (0, 0), "window": (time(0, 0), time(7, 0))})
    impossible = cfg.model_copy(
        update={"scenarios": cfg.scenarios.model_copy(update={"scenarios": (early,)})}
    )
    with pytest.raises(schedule.ScheduleError) as error:
        schedule.resolve(impossible)
    assert str(error.value) == f"{first.name} has no slot inside the run; widen its days or window"
