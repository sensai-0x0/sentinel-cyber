"""The parity vectors (ADR 0015 §6.3, §8, §9): the same file crates/sentinel-config runs.

Each vector is one evaluation. Findings are compared in their sorted order, then the exit code,
then the summary and its hash where the vector pins them. The fake file system is the vector's
`files` metadata turned into bytes; nothing here touches the real disk.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from sentinel_config import FileKind, MemoryFile, MemoryOpener, Owner, Snapshot
from sentinel_config._overlay import evaluate_with_extra

VECTORS_PATH = Path(__file__).resolve().parents[3] / "schemas" / "config" / "v1" / "vectors.json"
VECTORS: list[dict[str, Any]] = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["vectors"]

KINDS = {
    "regular": FileKind.REGULAR,
    "fifo": FileKind.FIFO,
    "dir": FileKind.DIRECTORY,
    "char_device": FileKind.CHAR_DEVICE,
    "symlink": FileKind.SYMLINK,
}
OWNERS = {"root": Owner.ROOT, "effective_uid": Owner.EFFECTIVE_UID, "other": Owner.OTHER}


def _text(pair: Mapping[str, str], key: str) -> str:
    """A name or value as Python sees it: bytes that are not UTF-8 decode with surrogateescape."""
    if key in pair:
        return pair[key]
    return base64.b64decode(pair[f"{key}_base64"]).decode("utf-8", "surrogateescape")


def snapshot_of(vector: Mapping[str, Any]) -> Snapshot:
    raw = vector["input"]["snapshot"]
    pairs = tuple((_text(p, "name"), _text(p, "value")) for p in raw["vars"])
    return Snapshot(pairs, raw_block=raw["raw_block"])


def _content(form: str, size: int) -> bytes:
    """Bytes of `size` that fail (or pass) a secret-file content check as the vector names."""
    match form:
        case "valid":
            return b"v" * (size - 1) + b"\n" if size else b""
        case "not_utf8":
            return b"\xff" * size
        case "nul":
            return b"v" * (size - 1) + b"\x00"
        case "control_char":
            return b"v" * (size - 1) + b"\x01"
        case "newline_only":
            return b"\n"
        case _:
            return b""


def opener_of(vector: Mapping[str, Any]) -> MemoryOpener:
    files: dict[str, MemoryFile] = {}
    for path, meta in vector["input"].get("files", {}).items():
        files[path] = MemoryFile(
            kind=KINDS[meta["kind"]],
            mode=int(meta.get("mode", "0400"), 8),
            owner=OWNERS[meta.get("owner", "root")],
            data=_content(meta.get("content", "empty"), meta.get("size", 0)),
            target=meta.get("target"),
            resolves_under_restricted=meta.get("resolves_under_restricted", False),
        )
    return MemoryOpener(files)


def run(vector: Mapping[str, Any]) -> Any:
    inp = vector["input"]
    return evaluate_with_extra(
        inp["service"],
        snapshot_of(vector),
        opener_of(vector),
        registry_extra=inp.get("registry_extra", ()),
        requests=inp.get("requests", ()),
        config_files={k: v.encode("utf-8") for k, v in inp.get("config_files", {}).items()},
    )


def test_every_vector_is_collected() -> None:
    assert len(VECTORS) >= 125
    assert len({v["id"] for v in VECTORS}) == len(VECTORS)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(vector: dict[str, Any]) -> None:
    result = run(vector)
    expected = vector["expected"]
    assert [list(f.as_tuple()) for f in result.findings] == expected["findings"]
    assert result.exit_code == expected["exit"]
    if "lines" in expected:
        assert list(result.lines()) == expected["lines"]
    if "summary" in expected:
        assert result.summary() == expected["summary"]
        assert result.config_hash == expected["config_hash"]
