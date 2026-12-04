#!/usr/bin/env python3
"""The active Rust toolchain is the exact release rust-toolchain.toml pins.

rust-toolchain.toml binds only rustup. A rustc earlier on PATH (Homebrew's, for one) ignores it,
and a newer release brings new clippy lints that turn `clippy -D warnings` red on unchanged code.
This gate makes that drift a clear message instead: the pin must be an exact release, and the
`rustc` and `cargo` that the other gates will run must both be that release.

Usage:
  python3 -I scripts/toolchain/check_toolchain.py     # verify.sh, rust scope; exit 1 on drift
"""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path

TOOLS = ("rustc", "cargo")
EXACT_RELEASE = re.compile(r"\d+\.\d+\.\d+")
VERSION_LINE = re.compile(r"(?P<tool>rustc|cargo) (?P<version>\d+\.\d+\.\d+)\b")
FIX_HINT = (
    "Use the pinned release: put ~/.cargo/bin ahead of other Rust installs on PATH (Homebrew's "
    "rustc ignores rust-toolchain.toml), then run `rustup toolchain install` in the repository. "
    "To move to a new release, change the pin in its own commit together with the lint fixes."
)


class ToolchainError(Exception):
    """The pin or a tool version cannot be read."""


def pinned_channel(text: str) -> str:
    """The exact release the toolchain file pins; floating or partial channels are refused."""
    try:
        channel = tomllib.loads(text).get("toolchain", {}).get("channel")
    except tomllib.TOMLDecodeError as error:
        raise ToolchainError(f"rust-toolchain.toml is not valid TOML: {error}") from None
    if not isinstance(channel, str):
        raise ToolchainError("rust-toolchain.toml has no [toolchain] channel")
    if not EXACT_RELEASE.fullmatch(channel):
        raise ToolchainError(
            f'rust-toolchain.toml channel "{channel}" must be an exact release such as "1.100.1"'
        )
    return channel


def tool_version(tool: str, line: str) -> str:
    """The release in a `<tool> --version` line."""
    match = VERSION_LINE.match(line.strip())
    if match is None or match["tool"] != tool:
        raise ToolchainError(f"cannot read the {tool} version from its --version output")
    return match["version"]


def mismatches(pinned: str, versions: dict[str, str]) -> list[str]:
    """One message per tool whose release is not the pin."""
    return [
        f"{tool} is {version}, but rust-toolchain.toml pins {pinned}"
        for tool, version in versions.items()
        if version != pinned
    ]


def run_version(tool: str) -> str:
    """`<tool> --version`, run as the other gates run it."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [tool, "--version"], capture_output=True, text=True, check=False, timeout=60
        )
    except FileNotFoundError:
        raise ToolchainError(f"{tool} is not on PATH") from None
    if done.returncode != 0:
        raise ToolchainError(f"{tool} --version failed")
    return done.stdout


def main(root: Path, version_of: Callable[[str], str] = run_version) -> int:
    try:
        pinned = pinned_channel((root / "rust-toolchain.toml").read_text(encoding="utf-8"))
        versions = {tool: tool_version(tool, version_of(tool)) for tool in TOOLS}
    except (OSError, ToolchainError) as error:
        sys.stderr.write(f"rust toolchain: {error}\n")
        return 1
    problems = mismatches(pinned, versions)
    for problem in problems:
        sys.stderr.write(f"rust toolchain: {problem}\n")
    if problems:
        sys.stderr.write(f"{FIX_HINT}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parents[2]))
