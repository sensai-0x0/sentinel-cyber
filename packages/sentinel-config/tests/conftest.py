"""Shared fixtures. Vector files are data: parse them, never run them."""

from __future__ import annotations

import json
import signal
from collections.abc import Iterator
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[3]
CONFIG_DIR = REPO / "schemas" / "config" / "v1"
VECTORS_PATH = CONFIG_DIR / "vectors.json"
REGISTRY_PATH = CONFIG_DIR / "flags.json"
PACKAGE_REGISTRY = Path(__file__).resolve().parents[1] / "src" / "sentinel_config" / "flags.json"

# A secret-file read that blocks (a FIFO, /dev/zero) must fail the test, not hang the suite.
GUARD_SECONDS = 5.0


def load_vectors() -> list[dict[str, Any]]:
    data: dict[str, Any] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    vectors: list[dict[str, Any]] = data["vectors"]
    return vectors


@pytest.fixture(scope="session")
def repo() -> Path:
    return REPO


def _expire(signum: int, frame: FrameType | None) -> None:
    raise TimeoutError(f"blocked for more than {GUARD_SECONDS} s")


@pytest.fixture
def timeout_guard() -> Iterator[None]:
    """Interrupt the test with TimeoutError if it blocks (SIGALRM, main thread, POSIX)."""
    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, GUARD_SECONDS)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
