"""Identities: people and service accounts. Pseudonymous IDs only (no names), per the spec."""

from __future__ import annotations

import random
from dataclasses import dataclass

from emitter.config import IdentityKind, OrganisationConfig, RoleConfig
from emitter.ids import stable_uuid
from emitter.rng import weighted_choice
from emitter.world.endpoints import Endpoint, OperatingSystem, home_egress

ENGINEER_MAC_PREFERENCE = 0.6


@dataclass(frozen=True, slots=True)
class Identity:
    id: str
    upn: str
    sam: str
    object_id: str
    role: str
    department: str
    kind: IdentityKind
    privileged: bool
    timezone: str
    primary_endpoint: str
    home_ip: str

    @property
    def is_human(self) -> bool:
        return self.kind is IdentityKind.HUMAN


def _assign_workstations(
    roles: list[tuple[str, RoleConfig]], endpoints: tuple[Endpoint, ...], rng: random.Random
) -> list[Endpoint]:
    """One workstation per person; engineers lean towards macOS, as in most companies."""
    macs = [e for e in endpoints if e.os is OperatingSystem.MACOS]
    windows = [e for e in endpoints if e.os is OperatingSystem.WINDOWS]
    rng.shuffle(macs)
    rng.shuffle(windows)
    assigned: list[Endpoint] = []
    for role_name, role in roles:
        for _ in range(role.count):
            wants_mac = role_name == "software_engineer" and rng.random() < ENGINEER_MAC_PREFERENCE
            pool = macs if (wants_mac and macs) or not windows else windows
            assigned.append(pool.pop())
    return assigned


def build_identities(
    organisation: OrganisationConfig, endpoints: tuple[Endpoint, ...], rng: random.Random
) -> tuple[Identity, ...]:
    humans = [(n, r) for n, r in organisation.roles.items() if r.kind is IdentityKind.HUMAN]
    services = [(n, r) for n, r in organisation.roles.items() if r.kind is IdentityKind.SERVICE]
    workstations = _assign_workstations(humans, endpoints, rng)
    servers = [e for e in endpoints if e.os is OperatingSystem.LINUX]

    identities: list[Identity] = []
    seats = iter(workstations)
    number = 0
    for role_name, role in humans:
        for _ in range(role.count):
            number += 1
            sam = f"user_{number:04d}"
            identities.append(
                _identity(
                    sam,
                    role_name,
                    role,
                    organisation.domain,
                    weighted_choice(rng, organisation.timezones),
                    next(seats).id,
                    home_egress(number - 1),
                )
            )
    number = 0
    for role_name, role in services:
        for _ in range(role.count):
            number += 1
            server = servers[(number - 1) % len(servers)]
            identities.append(
                _identity(
                    f"service_{number:04d}",
                    role_name,
                    role,
                    organisation.domain,
                    "UTC",
                    server.id,
                    server.static_ip or "",
                )
            )
    return tuple(identities)


def _identity(
    sam: str, role_name: str, role: RoleConfig, domain: str, zone: str, endpoint: str, ip: str
) -> Identity:
    return Identity(
        id=sam,
        upn=f"{sam}@{domain}",
        sam=sam,
        object_id=stable_uuid("identity", sam),
        role=role_name,
        department=role.department,
        kind=role.kind,
        privileged=role.privileged,
        timezone=zone,
        primary_endpoint=endpoint,
        home_ip=ip,
    )
