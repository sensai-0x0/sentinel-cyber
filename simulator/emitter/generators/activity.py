"""A person's working day as a session: sign-in, apps, role-weighted tasks, token refresh, logoff.

Sessions are planned per *local* calendar date (people keep local hours, wherever they are) and
emitted per *UTC* simulation day: a session is regenerated, deterministically, for each UTC day
it overlaps and clipped to that day, so a week streams in bounded memory.
"""

from __future__ import annotations

import random
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from emitter.config import GenerationConfig, SimulatorConfig
from emitter.generators import endpoint
from emitter.generators.authentication import (
    LogonType,
    SignIn,
    SignInCategory,
    SignInError,
    entra_sign_in,
    windows_logoff,
    windows_logon,
    windows_logon_failure,
)
from emitter.generators.base import Actor, Context, Emission
from emitter.generators.tasks import TASKS, TaskEnv
from emitter.rng import derive, weighted_choice
from emitter.world import World
from emitter.world.applications import App
from emitter.world.employees import Identity
from emitter.world.endpoints import OFFICE_POOL_SIZE, OperatingSystem, office_lease, vpn_egress

OFFICE_ZONES = frozenset({"Australia/Sydney", "Australia/Perth"})
WEEKEND = frozenset({5, 6})
MIN_SESSION_HOURS = 2.0


@dataclass(frozen=True, slots=True)
class Session:
    actor: Actor
    start: datetime
    end: datetime
    lunch_start: datetime
    lunch_end: datetime
    on_site: bool


def _local(on: date, at: time, zone: ZoneInfo) -> datetime:
    return datetime.combine(on, at, tzinfo=zone)


def _office_leases(generation: GenerationConfig, world: World, on: date) -> dict[str, str]:
    """On-site people get sequential leases from the office DHCP pool; overflow works remotely."""
    work = generation.work
    leases: dict[str, str] = {}
    for identity in world.identities:
        if not identity.is_human or identity.timezone not in OFFICE_ZONES:
            continue
        rng = derive(generation.seed, "on-site", identity.id, on.isoformat())
        if rng.random() < work.on_site_probability and len(leases) < OFFICE_POOL_SIZE:
            leases[identity.id] = office_lease(len(leases))
    return leases


def plan_session(
    config: SimulatorConfig,
    world: World,
    identity: Identity,
    on: date,
    leases: Mapping[str, str] | None = None,
) -> Session | None:
    generation: GenerationConfig = config.generation
    work = generation.work
    rng = derive(generation.seed, "session", identity.id, on.isoformat())
    attendance = work.weekend_attendance if on.weekday() in WEEKEND else work.weekday_attendance
    if rng.random() >= attendance:
        return None
    zone = ZoneInfo(identity.timezone)
    start = _local(on, work.start_mean, zone) + timedelta(
        minutes=rng.gauss(0, work.start_sd_minutes)
    )
    hours = max(MIN_SESSION_HOURS, rng.gauss(work.hours_mean, work.hours_sd))
    if on.weekday() in WEEKEND:
        hours = max(1.0, hours / 3)
    lunch = _local(on, work.lunch_start, zone) + timedelta(minutes=rng.gauss(0, 15))
    if leases is None:
        leases = _office_leases(generation, world, on)
    if identity.id in leases:
        ip, on_site = leases[identity.id], True
    elif identity.timezone in OFFICE_ZONES:
        ip, on_site = identity.home_ip, False
    else:
        ip, on_site = vpn_egress(int(identity.id.rsplit("_", 1)[-1])), False
    return Session(
        actor=Actor(identity, world.device_of(identity), ip),
        start=start,
        end=start + timedelta(hours=hours),
        lunch_start=lunch,
        lunch_end=lunch + timedelta(minutes=work.lunch_minutes),
        on_site=on_site,
    )


def _task_times(
    rng: random.Random, session: Session, per_hour: float, lunch_factor: float
) -> Iterator[datetime]:
    """Poisson arrivals at the role's rate, thinned over lunch."""
    t = session.start + timedelta(minutes=5)
    while True:
        t += timedelta(hours=rng.expovariate(per_hour))
        if t >= session.end - timedelta(minutes=5):
            return
        if session.lunch_start <= t < session.lunch_end and rng.random() > lunch_factor:
            continue
        yield t


def _sign_in(ctx: Context, world: World, session: Session, failure_rate: float) -> list[Emission]:
    actor, netbios = session.actor, world.organisation.netbios
    out: list[Emission] = []
    t = session.start
    windows = actor.device.os is OperatingSystem.WINDOWS
    if ctx.rng.random() < failure_rate:
        if windows:
            out.append(windows_logon_failure(ctx, t, actor, netbios))
        out.append(
            entra_sign_in(
                ctx,
                t,
                actor,
                SignIn(world.applications[App.WINDOWS_SIGN_IN], error=SignInError.INVALID_PASSWORD),
            )
        )
        t += timedelta(seconds=ctx.rng.uniform(8, 45))
    if windows:
        logon = LogonType.INTERACTIVE if session.on_site else LogonType.CACHED_INTERACTIVE
        out.append(windows_logon(ctx, t, actor, logon, netbios))
    out.append(
        entra_sign_in(
            ctx,
            t + timedelta(seconds=2),
            actor,
            SignIn(world.applications[App.WINDOWS_SIGN_IN], mfa=True),
        )
    )
    return out


def _token_refreshes(
    ctx: Context, world: World, session: Session, minutes: float
) -> list[Emission]:
    out: list[Emission] = []
    t = session.start + timedelta(minutes=minutes)
    apps = (App.EXCHANGE, App.TEAMS, App.SHAREPOINT)
    while t < session.end:
        app = world.applications[ctx.rng.choice(apps)]
        out.append(
            entra_sign_in(ctx, t, session.actor, SignIn(app, SignInCategory.NON_INTERACTIVE))
        )
        t += timedelta(minutes=minutes * ctx.rng.uniform(0.85, 1.15))
    return out


def session_emissions(
    config: SimulatorConfig, world: World, session: Session, on: date
) -> list[Emission]:
    identity = session.actor.identity
    role = world.organisation.roles[identity.role]
    ctx = Context(
        world,
        config.generation.simulation_id,
        derive(config.generation.seed, "flow", identity.id, on.isoformat()),
    )
    netbios = world.organisation.netbios
    out = _sign_in(ctx, world, session, config.generation.sign_in_failure_rate)

    processes: dict[str, endpoint.Process] = {}
    t = session.start + timedelta(seconds=20)
    for app in role.apps:
        t += timedelta(seconds=ctx.rng.uniform(3, 90))
        started, process = endpoint.process_start(ctx, t, session.actor, app, "", netbios)
        processes[app] = process
        out.append(started)

    env = TaskEnv(ctx, world, session.actor, processes)
    for at in _task_times(
        ctx.rng, session, role.tasks_per_hour, config.generation.work.lunch_activity_factor
    ):
        out.extend(TASKS[weighted_choice(ctx.rng, role.activities)](env, at))
    out.extend(_token_refreshes(ctx, world, session, config.generation.token_refresh_minutes))

    t = session.end
    for process in processes.values():
        out.append(endpoint.process_end(ctx, t, session.actor, process, netbios))
        t += timedelta(seconds=ctx.rng.uniform(1, 20))
    if session.actor.device.os is OperatingSystem.WINDOWS:
        out.append(windows_logoff(ctx, t, session.actor, netbios))
    return out


def human_day(
    config: SimulatorConfig, world: World, window_start: datetime, window_end: datetime
) -> list[Emission]:
    """Every human record whose time falls in [window_start, window_end)."""
    out: list[Emission] = []
    leases_by_day: dict[date, dict[str, str]] = {}
    for identity in world.identities:
        if not identity.is_human:
            continue
        zone = ZoneInfo(identity.timezone)
        first = (window_start.astimezone(zone) - timedelta(days=1)).date()
        for offset in range(3):
            on = first + timedelta(days=offset)
            leases = leases_by_day.get(on)
            if leases is None:
                leases = leases_by_day[on] = _office_leases(config.generation, world, on)
            session = plan_session(config, world, identity, on, leases)
            if session is None or session.end < window_start or session.start >= window_end:
                continue
            out.extend(
                e
                for e in session_emissions(config, world, session, on)
                if window_start <= e.time < window_end
            )
    return out
