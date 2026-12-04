"""The snapshot (ADR 0015 §6.3 step 1): the environment as ordered name/value pairs.

Completeness is an input, not host detection: `raw_block` says whether the pairs came from the
raw environment block, where a name present twice is visible. Python's `os.environ` collapses
duplicates, so the startup helper reads `/proc/self/environ` and records `raw_block=False` when
it cannot. Names and values that are not UTF-8 are decoded with surrogateescape, as Python does,
and evaluation reports them as `type_error`.

This module is one of the two places allowed to read the process environment (ADR 0015 §6.5).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Final

PROC_ENVIRON: Final = "/proc/self/environ"


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Ordered (name, value) pairs. Its repr holds names and values of neither kind."""

    pairs: tuple[tuple[str, str], ...]
    raw_block: bool

    def __post_init__(self) -> None:
        for pair in self.pairs:
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2  # noqa: PLR2004 - a pair
                or not all(isinstance(p, str) for p in pair)
            ):
                raise TypeError("a snapshot holds (name, value) pairs of str")

    def __repr__(self) -> str:
        return f"Snapshot(<{len(self.pairs)} pairs>, raw_block={self.raw_block})"

    __str__ = __repr__


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def parse_environ_block(block: bytes) -> tuple[tuple[str, str], ...]:
    """NUL-separated NAME=VALUE entries, split as libc, CPython and Rust's std do: at the first
    `=` after the first byte (so `=C:=x` is the name `=C:`); an entry without one is skipped."""
    pairs: list[tuple[str, str]] = []
    for entry in block.split(b"\x00"):
        split = entry.find(b"=", 1)
        if split < 0:
            continue
        pairs.append((_decode(entry[:split]), _decode(entry[split + 1 :])))
    return tuple(pairs)


def _process_pairs() -> tuple[tuple[str, str], ...]:
    return tuple((name, value) for name, value in os.environ.items())


def _agrees(block: tuple[tuple[str, str], ...], current: tuple[tuple[str, str], ...]) -> bool:
    """The start-time block still describes the process: the same names, and each current
    value is one the block holds for that name (a duplicate keeps every value it had)."""
    seen: dict[str, set[str]] = {}
    for name, value in block:
        seen.setdefault(name, set()).add(value)
    now = dict(current)
    return seen.keys() == now.keys() and all(v in seen[n] for n, v in now.items())


def _read_block(proc_environ: str) -> bytes | None:
    try:
        with open(proc_environ, "rb") as block:  # noqa: PTH123 - a /proc pseudo-file
            return block.read()
    except OSError:
        return None


def snapshot_from_process(proc_environ: str = PROC_ENVIRON) -> Snapshot:
    """The process's environment, with `raw_block` saying whether duplicates are visible.

    `/proc/self/environ` is the block the process started with. When it is readable and still
    agrees with `os.environ`, it is the snapshot (`raw_block=True`). When it cannot be read, or
    the process has changed its environment since it started, the snapshot is `os.environ`,
    which cannot show a duplicate, with `raw_block=False` (snapshot_incomplete).
    """
    current = _process_pairs()
    data = _read_block(proc_environ)
    if data is not None:
        pairs = parse_environ_block(data)
        if _agrees(pairs, current):
            return Snapshot(pairs, raw_block=True)
    return Snapshot(current, raw_block=False)
