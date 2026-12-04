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
    """NUL-separated NAME=VALUE entries; the first `=` splits; an entry without one has ""."""
    pairs: list[tuple[str, str]] = []
    for entry in block.split(b"\x00"):
        if not entry:
            continue
        name, _, value = entry.partition(b"=")
        pairs.append((_decode(name), _decode(value)))
    return tuple(pairs)


def snapshot_from_process(proc_environ: str = PROC_ENVIRON) -> Snapshot:
    """The process's environment. The raw block when readable; otherwise `os.environ`, which
    cannot show a duplicate, recorded as `raw_block=False` (snapshot_incomplete)."""
    try:
        with open(proc_environ, "rb") as block:  # noqa: PTH123 - a /proc pseudo-file
            return Snapshot(parse_environ_block(block.read()), raw_block=True)
    except OSError:
        pass
    pairs = tuple((name, value) for name, value in os.environ.items())
    return Snapshot(pairs, raw_block=False)
