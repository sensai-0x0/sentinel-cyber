"""The Rust toolchain gate: the active rustc and cargo are the release rust-toolchain.toml pins."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_toolchain as ct

PINNED = '[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n'


def test_reads_an_exact_pin() -> None:
    assert ct.pinned_channel(PINNED) == "1.100.1"


@pytest.mark.parametrize("channel", ["stable", "beta", "nightly", "1.100", "nightly-2026-11-01"])
def test_refuses_a_floating_or_partial_channel(channel: str) -> None:
    text = f'[toolchain]\nchannel = "{channel}"\n'
    with pytest.raises(ct.ToolchainError, match="exact release"):
        ct.pinned_channel(text)


def test_refuses_a_file_without_a_channel() -> None:
    with pytest.raises(ct.ToolchainError, match="channel"):
        ct.pinned_channel("[toolchain]\n")


@pytest.mark.parametrize(
    ("tool", "line", "version"),
    [
        ("rustc", "rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)", "1.100.1"),
        ("rustc", "rustc 1.81.0 (eeb90cda1 2024-09-04)", "1.81.0"),
        ("cargo", "cargo 1.100.1 (a1b2c3d4e 2026-11-20)", "1.100.1"),
    ],
)
def test_parses_tool_versions(tool: str, line: str, version: str) -> None:
    assert ct.tool_version(tool, line) == version


def test_refuses_unparseable_version_output() -> None:
    with pytest.raises(ct.ToolchainError, match="rustc"):
        ct.tool_version("rustc", "error: no such command")


def test_matching_tools_have_no_problems() -> None:
    assert ct.mismatches("1.100.1", {"rustc": "1.100.1", "cargo": "1.100.1"}) == []


def test_each_mismatched_tool_is_named_with_both_versions() -> None:
    problems = ct.mismatches("1.100.1", {"rustc": "1.81.0", "cargo": "1.100.1"})
    assert problems == ["rustc is 1.81.0, but rust-toolchain.toml pins 1.100.1"]


def test_main_passes_with_the_pinned_tools(tmp_path: Path) -> None:
    (tmp_path / "rust-toolchain.toml").write_text(PINNED, encoding="utf-8")
    versions = {"rustc": "rustc 1.100.1 (x 2026-11-25)", "cargo": "cargo 1.100.1 (y 2026-11-20)"}
    assert ct.main(tmp_path, versions.__getitem__) == 0


def test_main_fails_with_a_fix_hint(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "rust-toolchain.toml").write_text(PINNED, encoding="utf-8")
    versions = {"rustc": "rustc 1.101.0 (x 2027-01-08)", "cargo": "cargo 1.101.0 (y 2027-01-01)"}
    assert ct.main(tmp_path, versions.__getitem__) == 1
    err = capsys.readouterr().err
    assert "rustc is 1.101.0" in err
    assert "rustup toolchain install" in err


def test_main_reports_a_missing_tool(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "rust-toolchain.toml").write_text(PINNED, encoding="utf-8")

    def missing(tool: str) -> str:
        raise ct.ToolchainError(f"{tool} is not on PATH")

    assert ct.main(tmp_path, missing) == 1
    assert "rustc is not on PATH" in capsys.readouterr().err
