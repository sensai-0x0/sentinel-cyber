"""Assemble the world. Deterministic from (seed, organisation config)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property

from emitter.config import OrganisationConfig
from emitter.rng import derive
from emitter.world.applications import App, Application, build_applications
from emitter.world.employees import Identity, build_identities
from emitter.world.endpoints import Endpoint, build_endpoints
from emitter.world.resources import Resources, build_resources


@dataclass(frozen=True)
class World:
    organisation: OrganisationConfig
    endpoints: tuple[Endpoint, ...]
    identities: tuple[Identity, ...]
    applications: dict[App, Application]
    resources: Resources

    @cached_property
    def endpoint_by_id(self) -> dict[str, Endpoint]:
        return {endpoint.id: endpoint for endpoint in self.endpoints}

    @cached_property
    def identity_by_id(self) -> dict[str, Identity]:
        return {identity.id: identity for identity in self.identities}

    def device_of(self, identity: Identity) -> Endpoint:
        return self.endpoint_by_id[identity.primary_endpoint]

    def with_role(self, role: str) -> tuple[Identity, ...]:
        return tuple(i for i in self.identities if i.role == role)


def build_world(organisation: OrganisationConfig, seed: int) -> World:
    mix = organisation.endpoints
    endpoints = build_endpoints(mix.windows, mix.macos, mix.linux, organisation.domain)
    identities = build_identities(organisation, endpoints, derive(seed, "world", "identities"))
    return World(
        organisation=organisation,
        endpoints=endpoints,
        identities=identities,
        applications=build_applications(),
        resources=build_resources(organisation),
    )
