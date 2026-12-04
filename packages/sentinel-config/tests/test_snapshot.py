"""The snapshot (ADR 0015 §6.3 step 1): ordered pairs from the raw block, completeness as input."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sentinel_config import ENV_FLAG, MemoryOpener, Snapshot, evaluate
from sentinel_config.snapshot import parse_environ_block, snapshot_from_process


def test_raw_block_keeps_order_and_duplicates() -> None:
    block = b"A=1\x00B=x=y\x00A=2\x00EMPTY=\x00"
    assert parse_environ_block(block) == (("A", "1"), ("B", "x=y"), ("A", "2"), ("EMPTY", ""))


def test_raw_block_decodes_non_utf8_with_surrogateescape() -> None:
    (pair,) = parse_environ_block(b"N\xff=v\xfe\x00")
    assert pair == ("N\udcff", "v\udcfe")


def test_entries_split_as_libc_python_and_rust_do() -> None:
    """The `=` is searched from the second byte, and an entry without one is not a variable."""
    assert parse_environ_block(b"LONELY\x00=C:=x\x00") == (("=C:", "x"),)


def _current_pairs(tmp_path: Path) -> tuple[tuple[str, str], ...]:
    """This process's os.environ, through the library's own fallback."""
    return snapshot_from_process(str(tmp_path / "absent")).pairs


def _block(pairs: tuple[tuple[str, str], ...]) -> bytes:
    return b"".join(f"{n}={v}".encode("utf-8", "surrogateescape") + b"\x00" for n, v in pairs)


def test_proc_block_that_agrees_with_os_environ_sets_raw_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_FLAG, "dev")
    pairs = _current_pairs(tmp_path)
    block = tmp_path / "environ"
    block.write_bytes(_block((*pairs, (ENV_FLAG, "dev"))))  # a duplicate the block still shows
    snapshot = snapshot_from_process(str(block))
    assert snapshot.raw_block is True
    assert snapshot.pairs == (*pairs, (ENV_FLAG, "dev"))


@pytest.mark.parametrize("change", ["added", "changed", "removed"])
def test_os_environ_changed_after_start_makes_the_snapshot_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """/proc/self/environ is the start-time block; in-process changes are invisible to it."""
    monkeypatch.setenv("ZQ_STARTUP_VALUE", "before")
    block = tmp_path / "environ"
    block.write_bytes(_block(_current_pairs(tmp_path)))
    match change:
        case "added":
            monkeypatch.setenv("ZQ_ADDED_LATER", "1")
        case "changed":
            monkeypatch.setenv("ZQ_STARTUP_VALUE", "after")
        case _:
            monkeypatch.delenv("ZQ_STARTUP_VALUE")
    snapshot = snapshot_from_process(str(block))
    assert snapshot.raw_block is False
    assert snapshot.pairs == _current_pairs(tmp_path)
    result = evaluate("harness", Snapshot(((ENV_FLAG, "test"),), raw_block=False), MemoryOpener({}))
    assert [f.as_tuple() for f in result.findings] == [("error", "snapshot_incomplete", "*", None)]


def test_unreadable_block_falls_back_with_raw_block_false(tmp_path: Path) -> None:
    snapshot = snapshot_from_process(str(tmp_path / "absent"))
    assert snapshot.raw_block is False
    assert snapshot.pairs  # the process environment, through the library, is never empty here


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc is Linux only")
def test_default_reads_proc_on_linux() -> None:
    assert snapshot_from_process().raw_block is True


def test_incomplete_snapshot_is_a_warning_in_dev_and_recorded_in_the_summary() -> None:
    result = evaluate("harness", Snapshot(((ENV_FLAG, "dev"),), raw_block=False), MemoryOpener({}))
    assert [f.as_tuple() for f in result.findings] == [
        ("warning", "snapshot_incomplete", "*", None)
    ]
    assert result.summary()["snapshot"] == {"raw_block": False}


def test_snapshot_is_immutable() -> None:
    snapshot = Snapshot(((ENV_FLAG, "dev"),), raw_block=True)
    with pytest.raises(AttributeError):
        snapshot.raw_block = False  # type: ignore[misc]


def test_snapshot_rejects_non_string_pairs() -> None:
    with pytest.raises(TypeError):
        Snapshot(((b"A", "1"),), raw_block=True)  # type: ignore[arg-type]
