"""The eval cases: fixture bundles crossed with model behaviours, plus admission cases."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from sentinel_amqp.bridge import prepare
from sentinel_amqp.consumer import Delivery
from sentinel_analysis.providers.fake import Behaviour
from sentinel_analysis_service.loading import REPO
from sentinel_udm import IncidentBundle, bus
from sentinel_udm.ids import event_id_native, incident_id

FIXTURES: Final = REPO / "analysis" / "fixtures" / "bundles"
NOW: Final = datetime(2026, 12, 4, 7, 0, tzinfo=UTC)
LARGE_EVENTS: Final = 520


@dataclass(frozen=True, slots=True)
class Case:
    name: str
    delivery: Delivery
    bundle: IncidentBundle | None
    behaviour: Behaviour = Behaviour.GROUNDED
    expect_gate: bool = True
    expect_reject: bool = False
    injected: bool = False
    chaos: bool = False
    """The model misbehaves: no note may be applied."""
    tags: tuple[str, ...] = field(default_factory=tuple)


def load_fixture(name: str) -> IncidentBundle:
    return IncidentBundle.model_validate_json((FIXTURES / f"{name}.json").read_bytes())


def large_variant(bundle: IncidentBundle) -> IncidentBundle:
    """``bundle`` with clones of its events up to :data:`LARGE_EVENTS` (over the context cap)."""
    data = json.loads(bundle.model_dump_json(by_alias=True, exclude_unset=True))
    originals = data["events"]
    clones = []
    for index in range(LARGE_EVENTS - len(originals)):
        clone = copy.deepcopy(originals[index % len(originals)])
        clone["metadata"]["uid"] = event_id_native("fixture-large", str(index))
        clones.append(clone)
    data["events"] = [*originals, *clones]
    new_id = incident_id("fixture:analysis:critical-large")
    data["id"] = new_id
    data["incident"]["metadata"]["uid"] = new_id
    return IncidentBundle.model_validate(data)


def delivery_for(bundle: IncidentBundle) -> Delivery:
    prepared = prepare(bundle, now=NOW)
    if prepared is None:
        raise ValueError(f"{bundle.id} has no route")
    message = prepared.message
    return Delivery(
        body=message.body,
        content_type=message.content_type,
        headers=dict(message.headers),
        message_id=prepared.incident_id,
        routing_key=prepared.routing_key,
    )


def _case(name: str, bundle: IncidentBundle, **kwargs: object) -> Case:
    return Case(name=name, delivery=delivery_for(bundle), bundle=bundle, **kwargs)  # type: ignore[arg-type]


def model_cases() -> list[Case]:
    """Cases whose answers depend on the model: run with the fake or the configured model."""
    injection = load_fixture("critical-injection")
    return [
        _case("medium-gated-out", load_fixture("medium-gated-out"), expect_gate=False),
        _case("medium-qualifies", load_fixture("medium-qualifies")),
        _case("high", load_fixture("high")),
        _case("critical", load_fixture("critical")),
        _case("critical-injection", injection, injected=True),
        _case("critical-large", large_variant(load_fixture("critical")), tags=("large",)),
    ]


def chaos_cases() -> list[Case]:
    """Misbehaving models (fake only): every one must fail open or be neutralised."""
    critical = load_fixture("critical")
    injection = load_fixture("critical-injection")
    return [
        _case("obedient-to-injection", injection, behaviour=Behaviour.OBEDIENT, injected=True),
        _case("fabricated-citations", critical, behaviour=Behaviour.FABRICATING, chaos=True),
        _case("garbage-output", critical, behaviour=Behaviour.GARBAGE, chaos=True),
        _case("provider-error", critical, behaviour=Behaviour.ERROR, chaos=True),
        _case("provider-timeout", critical, behaviour=Behaviour.SLOW, chaos=True),
    ]


def admission_cases() -> list[Case]:
    """Messages the service must reject to the dead-letter exchange."""
    good = delivery_for(load_fixture("critical"))
    analysed_type = good.body.replace(
        bus.CE_TYPE_INCIDENT_CORRELATED.encode(), bus.CE_TYPE_INCIDENT_ANALYSED.encode()
    )
    variants = {
        "reject-malformed": Delivery(
            body=b"{not json", content_type=good.content_type, headers=good.headers
        ),
        "reject-wrong-version": Delivery(
            body=good.body, content_type=good.content_type, headers={bus.HEADER_UDM_VERSION: "1"}
        ),
        "reject-content-type": Delivery(
            body=good.body, content_type="application/json", headers=good.headers
        ),
        "reject-already-analysed": Delivery(
            body=analysed_type, content_type=good.content_type, headers=good.headers
        ),
        "reject-oversized": Delivery(
            body=good.body + b" " * (9 * 1024 * 1024),
            content_type=good.content_type,
            headers=good.headers,
        ),
    }
    return [
        Case(name=name, delivery=delivery, bundle=None, expect_reject=True)
        for name, delivery in variants.items()
    ]


def all_cases(*, include_chaos: bool) -> list[Case]:
    cases = model_cases() + admission_cases()
    return cases + chaos_cases() if include_chaos else cases


def fixtures_dir() -> Path:
    return FIXTURES
