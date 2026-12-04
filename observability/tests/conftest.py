"""Shared fixtures: an in-memory store with a fixed clock, a file store and a bare connection."""

from __future__ import annotations

import itertools
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from sentinel_obs import PrincipalKind, Store

START_MS = 1_764_579_600_000  # a fixed UTC start


@pytest.fixture
def store() -> Iterator[Store]:
    ticks = itertools.count(START_MS, 1000)  # one second per call
    with Store.open(":memory:", now_ms=lambda: next(ticks)) as opened:
        yield opened


@pytest.fixture
def org(store: Store) -> str:
    return store.org("corp")


@pytest.fixture
def svc(store: Store, org: str) -> str:
    return store.user(org, "sentineld", kind=PrincipalKind.SERVICE)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "obs" / "sentinel.sqlite3"


Bare = Callable[[Path], sqlite3.Connection]


@pytest.fixture
def bare() -> Iterator[Bare]:
    """Opens connections WITHOUT the Store's pragmas or checks: what a careless future writer (the
    Rust `sentineld`, a script) would get. `foreign_keys` and `recursive_triggers` are off, so only
    what the schema itself enforces holds. Closed at teardown."""
    opened: list[sqlite3.Connection] = []

    def connect(path: Path) -> sqlite3.Connection:
        connection = sqlite3.connect(path, isolation_level=None)
        opened.append(connection)
        assert connection.execute("PRAGMA foreign_keys").fetchone() == (0,)
        assert connection.execute("PRAGMA recursive_triggers").fetchone() == (0,)
        return connection

    yield connect
    for connection in opened:
        connection.close()
