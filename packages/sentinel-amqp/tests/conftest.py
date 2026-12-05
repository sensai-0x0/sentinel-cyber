"""Fakes for pika's blocking channel, and the reference bundle (hostile data: parsed, never run)."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from sentinel_udm import IncidentBundle

REPO = Path(__file__).resolve().parents[3]
BUNDLE_EXAMPLE = REPO / "schemas" / "udm" / "v2" / "examples" / "incident-bundle.json"
_BASE: dict[str, Any] = json.loads(BUNDLE_EXAMPLE.read_text(encoding="utf-8"))


@pytest.fixture
def bundle_data() -> dict[str, Any]:
    return copy.deepcopy(_BASE)


@pytest.fixture
def bundle(bundle_data: dict[str, Any]) -> IncidentBundle:
    return IncidentBundle.model_validate(bundle_data)


@dataclass
class Method:
    delivery_tag: int
    routing_key: str = "incident.critical"
    redelivered: bool = False


@dataclass
class Props:
    content_type: str | None = None
    headers: dict[str, object] | None = None
    message_id: str | None = None
    user_id: str | None = None


@dataclass
class FakeChannel:
    """Records every call; ``inbox`` feeds ``consume``; ``fail_publish`` raises on publish."""

    inbox: list[tuple[Method | None, Props | None, bytes | None]] = field(default_factory=list)
    calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = field(default_factory=list)
    fail_publish: BaseException | None = None

    def __getattr__(self, name: str) -> Any:
        def record(*args: Any, **kwargs: Any) -> None:
            self.calls.append((name, args, kwargs))

        return record

    def basic_publish(self, **kwargs: Any) -> None:
        self.calls.append(("basic_publish", (), kwargs))
        if self.fail_publish is not None:
            raise self.fail_publish

    def consume(self, queue: str, **kwargs: Any) -> Iterator[tuple[Any, Any, Any]]:
        self.calls.append(("consume", (queue,), kwargs))
        yield from self.inbox
        while True:  # idle forever after the inbox: the caller's idle timeout must stop it
            yield (None, None, None)

    def named(self, name: str) -> list[tuple[tuple[Any, ...], dict[str, Any]]]:
        return [(a, k) for n, a, k in self.calls if n == name]


@pytest.fixture
def channel() -> FakeChannel:
    return FakeChannel()


Frame = tuple[Method | None, Props | None, bytes | None]


@pytest.fixture
def frame() -> Any:
    """Build one ``consume`` frame: ``frame(tag, body=b"", redelivered=False, **props)``."""

    def make(tag: int, body: bytes = b"", *, redelivered: bool = False, **props: Any) -> Frame:
        return Method(tag, redelivered=redelivered), Props(**props), body

    return make
