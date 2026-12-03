"""What every generator produces: a timestamped source-native record plus the entities it touches.

`Emission` never carries a scenario label. Ground truth is tracked beside the stream by the
scheduler, so labels cannot leak onto the bus (AGENTS.md invariant 10).
"""

from __future__ import annotations

import itertools
import random
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from emitter.ids import stable_uuid
from emitter.world import World
from emitter.world.employees import Identity
from emitter.world.endpoints import Endpoint

EntityRef = tuple[str, str]  # (entity type, natural key), resolved with ids.entity_id


@dataclass(frozen=True, slots=True)
class Emission:
    time: datetime
    source_type: str
    subject: str
    data: Mapping[str, Any]
    key: str
    entities: tuple[EntityRef, ...] = ()

    def sort_key(self) -> tuple[datetime, str, str, str]:
        return (self.time, self.source_type, self.subject, self.key)


@dataclass(frozen=True, slots=True)
class Actor:
    """Who is acting, from which device and which network address, right now."""

    identity: Identity
    device: Endpoint
    ip: str

    def entities(self) -> tuple[EntityRef, ...]:
        return (("user", self.identity.upn), ("host", self.device.fqdn), ("ip", self.ip))


@dataclass
class Context:
    """Per-stream helper: the world plus a deterministic counter for native record IDs."""

    world: World
    simulation_id: str
    rng: random.Random
    _counter: itertools.count[int] = field(default_factory=itertools.count)

    def native_id(self, *parts: str) -> str:
        return stable_uuid(self.simulation_id, *parts, str(next(self._counter)))

    def pid(self) -> int:
        return self.rng.randrange(1000, 65000, 4)
