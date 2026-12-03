"""Typed settings: config/*.yaml for the simulation; the seed and broker credentials from env.

Every model is frozen and forbids unknown keys, so a typo in a YAML file fails fast at startup
instead of silently changing the simulation.

The seed is label material. With it and the committed config anyone can rebuild the ground
truth, so it never lives in a tracked file: it comes from `SENTINEL_SIM_SEED` (or an explicit
override in tests). The committed scenario config holds only windows; the exact day, time and
indicator of each planted scenario are drawn from the seed (`emitter.schedule`).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import datetime, time
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

Probability = Annotated[float, Field(ge=0.0, le=1.0)]

SEED_ENV = "SENTINEL_SIM_SEED"
# A guessable seed is as good as a published one: anyone could enumerate small integers and
# rebuild the labels. Seeds are 64-bit (`rng.derive` keeps 64 bits), drawn with `secrets`.
MIN_SEED = 1 << 32
MAX_SEED = 1 << 64
# Windows narrower than this would publish an exact time in all but name.
MIN_WINDOW_MINUTES = 120
MIN_DAY_SPAN = 2
# Keys that carry labels and must never appear in a committed config file.
LABEL_KEYS = frozenset({"seed", "malicious_indicator"})
PositiveFloat = Annotated[float, Field(gt=0.0)]


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class IdentityKind(StrEnum):
    HUMAN = "human"
    SERVICE = "service"


class Activity(StrEnum):
    """Units of work a person does in a session; each maps to a generator flow."""

    CRM_CASE = "crm_case"
    TXN_REVIEW = "txn_review"
    INVOICE_APPROVAL = "invoice_approval"
    PURCHASE_ORDER = "purchase_order"
    MAIL = "mail"
    TEAMS = "teams"
    SHAREPOINT = "sharepoint"
    ONEDRIVE = "onedrive"
    WEB = "web"
    CODE = "code"
    AZURE_OPS = "azure_ops"


class ServiceJob(StrEnum):
    """Scheduled work a service identity performs."""

    DB_SYNC = "db_sync"
    AZURE_INVENTORY = "azure_inventory"
    BACKUP = "backup"
    HEALTH_CHECK = "health_check"


class RoleConfig(_Frozen):
    count: int = Field(ge=0)
    department: str = Field(min_length=1)
    kind: IdentityKind = IdentityKind.HUMAN
    privileged: bool = False
    tasks_per_hour: PositiveFloat = 4.0
    activities: dict[Activity, PositiveFloat] = Field(default_factory=dict)
    jobs: dict[ServiceJob, PositiveFloat] = Field(default_factory=dict)
    apps: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _work_matches_kind(self) -> Self:
        if self.count and self.kind is IdentityKind.HUMAN and not self.activities:
            raise ValueError("human roles need at least one activity")
        if self.count and self.kind is IdentityKind.SERVICE and not self.jobs:
            raise ValueError("service roles need at least one job")
        return self


class EndpointMix(_Frozen):
    windows: int = Field(ge=0)
    macos: int = Field(ge=0)
    linux: int = Field(ge=0)

    @property
    def total(self) -> int:
        return self.windows + self.macos + self.linux


class OrganisationConfig(_Frozen):
    name: str
    domain: str = Field(pattern=r"^[a-z0-9.-]+\.example$")
    netbios: str = Field(pattern=r"^[A-Z0-9]{1,15}$")
    endpoints: EndpointMix
    roles: dict[str, RoleConfig]
    timezones: dict[str, PositiveFloat]
    customers: int = Field(ge=1)
    financial_transactions: int = Field(ge=1)
    azure_resource_groups: int = Field(ge=1)
    sharepoint_sites: int = Field(ge=1)

    @field_validator("timezones")
    @classmethod
    def _known_zones(cls, value: dict[str, float]) -> dict[str, float]:
        for zone in value:
            try:
                ZoneInfo(zone)
            except ZoneInfoNotFoundError as error:
                raise ValueError(f"unknown IANA timezone {zone!r}") from error
        return value

    @model_validator(mode="after")
    def _enough_endpoints(self) -> Self:
        humans = sum(r.count for r in self.roles.values() if r.kind is IdentityKind.HUMAN)
        workstations = self.endpoints.windows + self.endpoints.macos
        if humans > workstations:
            raise ValueError(f"{humans} people need a workstation each; only {workstations}")
        if self.endpoints.linux < 1:
            raise ValueError("service jobs need at least one linux server")
        return self


class WorkPattern(_Frozen):
    start_mean: time = time(8, 45)
    start_sd_minutes: PositiveFloat = 40.0
    hours_mean: PositiveFloat = 8.5
    hours_sd: PositiveFloat = 1.0
    lunch_start: time = time(12, 15)
    lunch_minutes: PositiveFloat = 45.0
    lunch_activity_factor: Probability = 0.3
    weekday_attendance: Probability = 0.92
    weekend_attendance: Probability = 0.05
    on_site_probability: Probability = 0.55


class GenerationConfig(_Frozen):
    simulation_id: str = Field(pattern=r"^[A-Z0-9-]{3,40}$")
    # Secret: hidden from repr() and model_dump() so a logged or dumped config cannot leak it.
    seed: int = Field(
        ge=MIN_SEED,
        lt=MAX_SEED,
        repr=False,
        exclude=True,
        description="Secret. From SENTINEL_SIM_SEED; never in a tracked file or on a command line.",
    )
    start: datetime
    duration_days: int = Field(ge=1, le=90)
    home_timezone: str = "Australia/Sydney"
    work: WorkPattern = WorkPattern()
    sign_in_failure_rate: Probability = 0.012
    token_refresh_minutes: PositiveFloat = 65.0
    ingest_lag_seconds: tuple[float, float] = (0.05, 1.8)
    duplicate_rate: Probability = 0.0005

    @field_validator("start")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("start must carry a timezone, e.g. 2026-12-01T00:00:00Z")
        return value

    @field_validator("ingest_lag_seconds")
    @classmethod
    def _ordered_lag(cls, value: tuple[float, float]) -> tuple[float, float]:
        low, high = value
        if not 0 <= low <= high:
            raise ValueError("ingest_lag_seconds must be [min, max] with 0 <= min <= max")
        return value


class ScenarioName(StrEnum):
    T01_KNOWN_MALICIOUS_INDICATOR = "t01-known-malicious-indicator"
    T02_PRIVILEGED_IDENTITY_COMPROMISE = "t02-privileged-identity-compromise"
    T03_SENSITIVE_DATA_POLICY_VIOLATION = "t03-sensitive-data-policy-violation"
    T04_SERVICE_ACCOUNT_DRIFT = "t04-service-account-drift"
    T05_CUSTOMER_RECORD_DEVIATION = "t05-customer-record-deviation"
    T06_RELATIONSHIP_DRIFT = "t06-relationship-drift"
    B01_APPROVED_ADMIN_MAINTENANCE = "b01-approved-admin-maintenance"
    B02_SUPPORT_ESCALATION = "b02-support-escalation"
    B03_GLOBAL_TEAM_AFTER_HOURS = "b03-global-team-after-hours"


class ScenarioSpec(_Frozen):
    """Where a scenario may fall. The exact day and time come from the secret seed."""

    name: ScenarioName
    enabled: bool = True
    days: tuple[int, int] = Field(description="Inclusive day-offset range from the start.")
    window: tuple[time, time] = Field(
        description="Local start-time window in the home timezone; may wrap past midnight."
    )

    @field_validator("days")
    @classmethod
    def _ordered_days(cls, value: tuple[int, int]) -> tuple[int, int]:
        low, high = value
        if not 0 <= low <= high:
            raise ValueError("days must be [first, last] with 0 <= first <= last")
        if high - low + 1 < MIN_DAY_SPAN:
            raise ValueError(f"days must span at least {MIN_DAY_SPAN} days")
        return value

    @field_validator("window")
    @classmethod
    def _wide_window(cls, value: tuple[time, time]) -> tuple[time, time]:
        begin, end = (t.hour * 60 + t.minute for t in value)
        if (end - begin) % (24 * 60) < MIN_WINDOW_MINUTES:
            raise ValueError(f"window must be at least {MIN_WINDOW_MINUTES} minutes wide")
        return value


class ScenariosConfig(_Frozen):
    scenarios: tuple[ScenarioSpec, ...]

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [spec.name for spec in self.scenarios]
        if len(names) != len(set(names)):
            raise ValueError("each scenario may appear once")
        return self


class SimulatorConfig(_Frozen):
    organisation: OrganisationConfig
    generation: GenerationConfig
    scenarios: ScenariosConfig

    @model_validator(mode="after")
    def _scenarios_inside_run(self) -> Self:
        for spec in self.scenarios.scenarios:
            if spec.enabled and spec.days[1] >= self.generation.duration_days:
                raise ValueError(
                    f"{spec.name} may fall on day {spec.days[1]} but the run lasts "
                    f"{self.generation.duration_days} day(s); narrow its days or extend the run"
                )
        return self

    @property
    def home_zone(self) -> ZoneInfo:
        return ZoneInfo(self.generation.home_timezone)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ConfigError(f"missing config file {path}") from error
    except yaml.YAMLError as error:
        raise ConfigError(f"{path} is not valid YAML: {error}") from error
    if not isinstance(loaded, dict):
        raise ConfigError(f"{path} must contain a mapping at the top level")
    return loaded


class ConfigError(Exception):
    """Configuration is missing or invalid; the message says which file and why."""


def _reject_label_keys(path: Path, loaded: dict[str, Any]) -> None:
    leaked = sorted(LABEL_KEYS & loaded.keys())
    if leaked:
        raise ConfigError(
            f"{path} sets {', '.join(leaked)}; these are labels and must not be in a "
            f"tracked file. Set the seed with {SEED_ENV}; indicators come from the seed."
        )


def _seed_from_env(environ: Mapping[str, str]) -> int:
    raw = environ.get(SEED_ENV)
    if raw is None or not raw.strip():
        raise ConfigError(
            f"{SEED_ENV} is not set. Generate a secret seed with "
            "`python3 -c 'import secrets; print(secrets.randbits(64))'` and keep it out of git."
        )
    try:
        seed = int(raw.strip())
    except ValueError:
        # Never echo the value: it is a secret.
        raise ConfigError(f"{SEED_ENV} must be a decimal integer") from None
    return _checked_seed(seed)


def _checked_seed(seed: object) -> int:
    """Range-check here so pydantic never sees a bad seed and echoes it in an error."""
    if isinstance(seed, bool) or not isinstance(seed, int) or not MIN_SEED <= seed < MAX_SEED:
        raise ConfigError(
            "the seed must be an integer in [2**32, 2**64); draw one with secrets.randbits(64)"
        )
    return seed


def load(
    config_dir: Path,
    *,
    overrides: dict[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
) -> SimulatorConfig:
    """Load organisation.yaml, generation.yaml and scenarios.yaml from `config_dir`.

    `overrides` replaces top-level generation keys (e.g. duration_days). A `seed` override is
    for tests only: never put the seed on a command line, where `ps` and shell history keep it.
    Without one the seed comes from `SENTINEL_SIM_SEED`.

    Validation errors are reported without their input values, which could hold the seed.
    """
    overrides = overrides or {}
    generation_path = config_dir / "generation.yaml"
    scenarios_path = config_dir / "scenarios.yaml"
    generation_file = _read_yaml(generation_path)
    scenarios_file = _read_yaml(scenarios_path)
    _reject_label_keys(generation_path, generation_file)
    _reject_label_keys(scenarios_path, scenarios_file)
    generation = {**generation_file, **overrides}
    if "seed" in overrides:
        generation["seed"] = _checked_seed(overrides["seed"])
    else:
        generation["seed"] = _seed_from_env(os.environ if environ is None else environ)
    try:
        return SimulatorConfig.model_validate(
            {
                "organisation": _read_yaml(config_dir / "organisation.yaml"),
                "generation": generation,
                "scenarios": scenarios_file,
            }
        )
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in item['loc']) or 'config'}: {item['msg']}"
            for item in error.errors(include_input=False, include_url=False)
        )
        raise ConfigError(f"invalid simulator config: {problems}") from None


class BrokerSettings(BaseSettings):
    """RabbitMQ connection from the environment. The URL carries credentials, so it is secret.

    The simulator's broker user may only publish to `sentinel.raw` (ADR 0005).
    """

    model_config = SettingsConfigDict(env_prefix="SENTINEL_EMITTER_", extra="ignore", frozen=True)

    amqp_url: SecretStr = Field(description="amqps://user:pass@host:5671/sentinel")
    exchange: str = "sentinel.raw"
    confirm_timeout_seconds: PositiveFloat = 30.0
    max_retries: int = Field(default=5, ge=0, le=20)
