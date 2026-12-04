"""Service identities and endpoint background: scheduled, regular and 24/7.

Each service account has one primary job, a fixed cadence and a small fixed set of resources it
touches. That stable baseline is what makes gradual drift (scenario T04) detectable at all.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from emitter.config import ServiceJob, SimulatorConfig
from emitter.generators import cloud, database, endpoint, network
from emitter.generators.authentication import SignIn, SignInCategory, entra_sign_in
from emitter.generators.base import Actor, Context, Emission
from emitter.rng import derive, weighted_choice
from emitter.world import World
from emitter.world.applications import App
from emitter.world.employees import Identity

CADENCES_MINUTES = (5, 10, 15, 30, 60)
TOKEN_LIFETIME = timedelta(minutes=60)
BASELINE_GROUPS = 3
HEARTBEAT_HOURS = 2.0


@dataclass(frozen=True, slots=True)
class ServiceProfile:
    identity: Identity
    job: ServiceJob
    cadence: timedelta
    phase: timedelta
    groups: tuple[str, ...]


def service_profile(config: SimulatorConfig, world: World, identity: Identity) -> ServiceProfile:
    rng = derive(config.generation.seed, "service-profile", identity.id)
    role = world.organisation.roles[identity.role]
    cadence = timedelta(minutes=rng.choice(CADENCES_MINUTES))
    groups = tuple(
        rng.sample(
            world.resources.resource_groups,
            min(BASELINE_GROUPS, len(world.resources.resource_groups)),
        )
    )
    phase = timedelta(seconds=rng.uniform(0, cadence.total_seconds()))
    return ServiceProfile(identity, weighted_choice(rng, role.jobs), cadence, phase, groups)


def run_job(
    ctx: Context, world: World, profile: ServiceProfile, actor: Actor, at: datetime
) -> list[Emission]:
    rng, res, netbios = ctx.rng, world.resources, world.organisation.netbios
    match profile.job:
        case ServiceJob.DB_SYNC:
            ops = res.databases["operations"]
            return [
                database.select_row(
                    ctx,
                    at + timedelta(seconds=i * rng.uniform(0.2, 2)),
                    actor,
                    ops,
                    "work_orders",
                    "order_id",
                    f"wo_{rng.randrange(1, 60000):06d}",
                    application="etl-sync",
                )
                for i in range(rng.randint(1, 4))
            ]
        case ServiceJob.AZURE_INVENTORY:
            subscription = f"/subscriptions/{res.subscription_id}"
            out = [cloud.activity(ctx, at, actor, cloud.LIST_RESOURCES, subscription)]
            group = res.resource_group_id(rng.choice(profile.groups))
            out.append(
                cloud.activity(
                    ctx, at + timedelta(seconds=rng.uniform(1, 5)), actor, cloud.READ_GROUP, group
                )
            )
            return out
        case ServiceJob.BACKUP:
            start, proc = endpoint.process_start(
                ctx, at, actor, "backup-client", "backup --tag scheduled /srv/data", netbios
            )
            snapshot = f"/var/backups/snapshot-{at:%Y%m%d%H%M}.pack"
            return [
                start,
                endpoint.file_create(
                    ctx, at + timedelta(seconds=rng.uniform(5, 40)), actor, proc, snapshot, netbios
                ),
                endpoint.process_end(
                    ctx, at + timedelta(seconds=rng.uniform(45, 180)), actor, proc, netbios
                ),
            ]
        case ServiceJob.HEALTH_CHECK:
            start, proc = endpoint.process_start(
                ctx, at, actor, "python", "/opt/jobs/healthcheck.py", netbios
            )
            out = [start]
            connect = network.network_connect(
                ctx,
                at + timedelta(milliseconds=300),
                actor,
                proc,
                world.applications[App.CRM].address,
                443,
            )
            if connect is not None:
                out.append(connect)
            out.append(
                endpoint.process_end(
                    ctx, at + timedelta(seconds=rng.uniform(1, 4)), actor, proc, netbios
                )
            )
            return out


def service_day(
    config: SimulatorConfig, world: World, window_start: datetime, window_end: datetime
) -> list[Emission]:
    out: list[Emission] = []
    day_key = window_start.date().isoformat()
    for identity in world.identities:
        if identity.is_human:
            continue
        profile = service_profile(config, world, identity)
        device = world.device_of(identity)
        actor = Actor(identity, device, device.static_ip or identity.home_ip)
        ctx = Context(
            world,
            config.generation.simulation_id,
            derive(config.generation.seed, "service", identity.id, day_key),
        )
        token_expires = window_start
        at = window_start + profile.phase
        while at < window_end:
            jittered = at + timedelta(
                seconds=ctx.rng.uniform(-0.1, 0.1) * profile.cadence.total_seconds()
            )
            if window_start <= jittered < window_end:
                if jittered >= token_expires:
                    app = world.applications[App.AZURE_PORTAL]
                    out.append(
                        entra_sign_in(
                            ctx, jittered, actor, SignIn(app, SignInCategory.MANAGED_IDENTITY)
                        )
                    )
                    token_expires = jittered + TOKEN_LIFETIME
                out.extend(
                    e
                    for e in run_job(ctx, world, profile, actor, jittered + timedelta(seconds=1))
                    if e.time < window_end
                )
            at += profile.cadence
    return out


def background_day(
    config: SimulatorConfig, world: World, window_start: datetime, window_end: datetime
) -> list[Emission]:
    """Endpoint agent health reports from every device, assigned or not, every ~2 hours."""
    out: list[Emission] = []
    owners = {identity.primary_endpoint: identity for identity in world.identities}
    netbios = world.organisation.netbios
    day_key = window_start.date().isoformat()
    for device in world.endpoints:
        owner = owners.get(device.id)
        if owner is None:
            continue
        ctx = Context(
            world,
            config.generation.simulation_id,
            derive(config.generation.seed, "agent", device.id, day_key),
        )
        actor = Actor(owner, device, device.static_ip or owner.home_ip)
        at = window_start + timedelta(minutes=ctx.rng.uniform(0, HEARTBEAT_HOURS * 60))
        while at < window_end:
            started, proc = endpoint.process_start(
                ctx, at, actor, "endpoint-agent", "--report-health", netbios
            )
            out.append(started)
            ended = endpoint.process_end(
                ctx, at + timedelta(seconds=ctx.rng.uniform(2, 15)), actor, proc, netbios
            )
            if ended.time < window_end:
                out.append(ended)
            at += timedelta(hours=HEARTBEAT_HOURS * ctx.rng.uniform(0.9, 1.1))
    return out
