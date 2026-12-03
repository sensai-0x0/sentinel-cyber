"""Typed settings: config/*.yaml for the simulation, environment for broker credentials.

Every model is frozen and forbids unknown keys, so a typo in a YAML file fails fast at startup
instead of silently changing the simulation.
"""

from __future__ import annotations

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
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

Probability = Annotated[float, Field(ge=0.0, le=1.0)]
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
    seed: int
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
    name: ScenarioName
    enabled: bool = True
    day: int = Field(ge=0, description="Day offset from the simulation start.")
    at: time = Field(description="Local start time in the home timezone.")


class ScenariosConfig(_Frozen):
    scenarios: tuple[ScenarioSpec, ...]
    malicious_indicator: str = Field(pattern=r"^198\.51\.100\.\d{1,3}$")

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
            if spec.enabled and spec.day >= self.generation.duration_days:
                raise ValueError(
                    f"{spec.name} is scheduled on day {spec.day} but the run lasts "
                    f"{self.generation.duration_days} day(s); disable it or extend the run"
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


def load(config_dir: Path, *, overrides: dict[str, Any] | None = None) -> SimulatorConfig:
    """Load organisation.yaml, generation.yaml and scenarios.yaml from `config_dir`.

    `overrides` replaces top-level generation keys (e.g. seed, duration_days) from the CLI.
    """
    generation = {**_read_yaml(config_dir / "generation.yaml"), **(overrides or {})}
    return SimulatorConfig.model_validate(
        {
            "organisation": _read_yaml(config_dir / "organisation.yaml"),
            "generation": generation,
            "scenarios": _read_yaml(config_dir / "scenarios.yaml"),
        }
    )


class BrokerSettings(BaseSettings):
    """RabbitMQ connection from the environment. The URL carries credentials, so it is secret.

    The simulator's broker user may only publish to `sentinel.raw` (ADR 0005).
    """

    model_config = SettingsConfigDict(env_prefix="SENTINEL_EMITTER_", extra="ignore", frozen=True)

    amqp_url: SecretStr = Field(description="amqps://user:pass@host:5671/sentinel")
    exchange: str = "sentinel.raw"
    confirm_timeout_seconds: PositiveFloat = 30.0
    max_retries: int = Field(default=5, ge=0, le=20)
