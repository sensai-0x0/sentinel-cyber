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


def test_an_entry_without_equals_is_a_name_with_an_empty_value() -> None:
    assert parse_environ_block(b"LONELY\x00") == (("LONELY", ""),)


def test_proc_block_read_sets_raw_block(tmp_path: Path) -> None:
    block = tmp_path / "environ"
    block.write_bytes(f"{ENV_FLAG}=dev\x00{ENV_FLAG}=dev\x00".encode())
    snapshot = snapshot_from_process(str(block))
    assert snapshot.raw_block is True
    assert snapshot.pairs == ((ENV_FLAG, "dev"), (ENV_FLAG, "dev"))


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
