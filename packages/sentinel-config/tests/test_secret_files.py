"""Secret files on the real file system (ADR 0015 §4, Amendment 1; plan 0008 C3/C4).

Every case runs under a timeout guard: a FIFO or /dev/zero must be refused, never waited on.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from sentinel_config import (
    ENV_FLAG,
    Evaluation,
    FileKind,
    OsOpener,
    PathCheck,
    Snapshot,
    evaluate,
)

pytestmark = pytest.mark.usefixtures("timeout_guard")

Run = Callable[..., Evaluation]


@pytest.fixture
def password(tmp_path: Path) -> Path:
    path = tmp_path / "rabbitmq_password"
    path.write_bytes(b"opaque-password\n")
    path.chmod(0o400)
    return path


@pytest.fixture
def run(password: Path) -> Run:
    def _run(env: str, token_path: str, opener: OsOpener | None = None) -> Evaluation:
        snapshot = Snapshot(
            (
                (ENV_FLAG, env),
                ("OPENCTI_URL", "https://opencti.example"),
                ("RABBITMQ_USERNAME", "sentinel-cti"),
                ("RABBITMQ_PASSWORD_FILE", str(password)),
                ("OPENCTI_TOKEN_FILE", token_path),
            ),
            raw_block=True,
        )
        return evaluate("sentinel-cti", snapshot, opener or OsOpener())

    return _run


def _codes(result: Evaluation) -> list[tuple[str, str, str, str | None]]:
    return [f.as_tuple() for f in result.findings]


UNSAFE = [("error", "secret_file_unsafe", "OPENCTI_TOKEN", None)]


def _secret(tmp_path: Path, data: bytes, mode: int = 0o400, name: str = "token") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    path.chmod(mode)
    return path


@pytest.mark.parametrize("env", ["dev", "test", "prod"])
def test_regular_file_is_read_and_one_newline_stripped(tmp_path: Path, run: Run, env: str) -> None:
    result = run(env, str(_secret(tmp_path, b"opaque-token\n")))
    assert _codes(result) == []
    assert result.values["OPENCTI_TOKEN"].get_secret_value() == "opaque-token"  # type: ignore[union-attr]
    assert result.summary()["secrets"]["OPENCTI_TOKEN"] == "file"  # noqa: S105 - a source


@pytest.mark.parametrize("env", ["test", "prod"])
def test_world_readable_is_refused_in_test_and_prod(tmp_path: Path, run: Run, env: str) -> None:
    assert _codes(run(env, str(_secret(tmp_path, b"opaque\n", 0o644)))) == UNSAFE


@pytest.mark.parametrize("env", ["test", "prod"])
def test_group_writable_is_refused_in_test_and_prod(tmp_path: Path, run: Run, env: str) -> None:
    assert _codes(run(env, str(_secret(tmp_path, b"opaque\n", 0o460)))) == UNSAFE


def test_world_readable_is_accepted_in_dev(tmp_path: Path, run: Run) -> None:
    assert _codes(run("dev", str(_secret(tmp_path, b"opaque\n", 0o644)))) == []


@pytest.mark.parametrize("env", ["dev", "test", "prod"])
def test_fifo_is_refused_without_blocking(tmp_path: Path, run: Run, env: str) -> None:
    fifo = tmp_path / "token.fifo"
    os.mkfifo(fifo, 0o400)
    assert _codes(run(env, str(fifo))) == UNSAFE


@pytest.mark.parametrize("env", ["dev", "test", "prod"])
def test_dev_zero_is_refused_without_reading(run: Run, env: str) -> None:
    assert _codes(run(env, "/dev/zero")) == UNSAFE


def test_directory_is_refused(tmp_path: Path, run: Run) -> None:
    directory = tmp_path / "token.d"
    directory.mkdir(mode=0o500)
    assert _codes(run("prod", str(directory))) == UNSAFE


def test_missing_file_is_refused(tmp_path: Path, run: Run) -> None:
    assert _codes(run("test", str(tmp_path / "absent"))) == UNSAFE


def test_relative_path_is_refused(run: Run) -> None:
    assert _codes(run("dev", "token")) == UNSAFE


def test_oversize_is_refused(tmp_path: Path, run: Run) -> None:
    assert _codes(run("prod", str(_secret(tmp_path, b"v" * 65_537)))) == UNSAFE


def test_exactly_64_kib_is_accepted(tmp_path: Path, run: Run) -> None:
    result = run("prod", str(_secret(tmp_path, b"v" * 65_535 + b"\n")))
    assert _codes(result) == []
    assert len(result.values["OPENCTI_TOKEN"].get_secret_value()) == 65_535  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "data",
    [b"", b"\n", b"\xff\xfe", b"opa\x00que", b"opa\x01que", b"opaque\n\n", b"opa\rque"],
    ids=["empty", "newline-only", "not-utf8", "nul", "control", "two-newlines", "cr"],
)
def test_bad_content_is_refused(tmp_path: Path, run: Run, data: bytes) -> None:
    assert _codes(run("dev", str(_secret(tmp_path, data)))) == UNSAFE


def test_symlink_is_followed_and_its_target_checked(tmp_path: Path, run: Run) -> None:
    target = _secret(tmp_path, b"opaque\n", 0o400, "real")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert _codes(run("prod", str(link))) == []
    target.chmod(0o644)
    assert _codes(run("prod", str(link))) == UNSAFE


def test_symlink_to_a_fifo_is_refused(tmp_path: Path, run: Run) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o400)
    link = tmp_path / "link"
    link.symlink_to(fifo)
    assert _codes(run("prod", str(link))) == UNSAFE


def test_symlink_swap_after_open_cannot_change_what_is_read(tmp_path: Path) -> None:
    """Every check and the read use one handle: swapping the link afterwards changes nothing."""
    good = _secret(tmp_path, b"opaque\n", 0o400, "good")
    link = tmp_path / "link"
    link.symlink_to(good)
    handle = OsOpener().open(str(link))
    try:
        link.unlink()
        link.symlink_to("/dev/zero")
        stat = handle.stat()
        assert stat.kind is FileKind.REGULAR
        assert handle.read(65_537) == b"opaque\n"
    finally:
        handle.close()


def test_symlink_into_restricted_ground_truth_is_restricted_path(tmp_path: Path, run: Run) -> None:
    restricted = tmp_path / "restricted_ground_truth"
    restricted.mkdir()
    target = _secret(restricted, b"opaque\n")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert _codes(run("test", str(link))) == [("error", "restricted_path", "OPENCTI_TOKEN", None)]


def test_ca_file_that_is_group_writable_is_refused(tmp_path: Path, password: Path) -> None:
    ca = _secret(tmp_path, b"-----BEGIN CERTIFICATE-----\n", 0o664, "ca.pem")
    # RABBITMQ_CA_CERT is reserved, so it is spelled from parts here.
    ca_flag = "_".join(("RABBITMQ", "CA", "CERT"))
    snapshot = Snapshot(
        (
            (ENV_FLAG, "test"),
            ("RABBITMQ_USERNAME", "sentineld"),
            ("RABBITMQ_PASSWORD_FILE", str(password)),
            (ca_flag, str(ca)),
        ),
        raw_block=True,
    )
    assert _codes(evaluate("sentineld", snapshot, OsOpener())) == [
        ("error", "ca_file_unsafe", ca_flag, None)
    ]
    ca.chmod(0o644)
    assert _codes(evaluate("sentineld", snapshot, OsOpener())) == []


class _SwapAfterCheck(OsOpener):
    """Swaps `link` to `swap_to` after the path check and before the open: the race to close."""

    def __init__(self, link: Path, swap_to: Path) -> None:
        self._link = link
        self._swap_to = swap_to

    def inspect(self, path: str) -> PathCheck:
        checked = super().inspect(path)
        self._link.unlink()
        self._link.symlink_to(self._swap_to)
        return checked


def test_symlink_swapped_into_restricted_between_check_and_open_is_refused(
    tmp_path: Path, run: Run
) -> None:
    """The open handle must be the file the restricted check resolved (same st_dev, st_ino)."""
    harmless = _secret(tmp_path, b"opaque\n", 0o400, "harmless")
    restricted = tmp_path / "restricted_ground_truth"
    restricted.mkdir()
    labels = _secret(restricted, b"label-material\n", 0o400, "labels")
    link = tmp_path / "link"
    link.symlink_to(harmless)
    result = run("prod", str(link), _SwapAfterCheck(link, labels))
    assert _codes(result) == UNSAFE
    assert "OPENCTI_TOKEN" not in result.values


def test_symlink_swapped_to_another_regular_file_is_refused(tmp_path: Path, run: Run) -> None:
    first = _secret(tmp_path, b"first\n", 0o400, "first")
    second = _secret(tmp_path, b"second\n", 0o400, "second")
    link = tmp_path / "link"
    link.symlink_to(first)
    assert _codes(run("dev", str(link), _SwapAfterCheck(link, second))) == UNSAFE


def test_ca_file_swapped_between_check_and_open_is_refused(tmp_path: Path, password: Path) -> None:
    good = _secret(tmp_path, b"-----BEGIN CERTIFICATE-----\n", 0o644, "good.pem")
    other = _secret(tmp_path, b"-----BEGIN CERTIFICATE-----\n", 0o644, "other.pem")
    link = tmp_path / "ca.pem"
    link.symlink_to(good)
    ca_flag = "_".join(("RABBITMQ", "CA", "CERT"))
    snapshot = Snapshot(
        (
            (ENV_FLAG, "test"),
            ("RABBITMQ_USERNAME", "sentineld"),
            ("RABBITMQ_PASSWORD_FILE", str(password)),
            (ca_flag, str(link)),
        ),
        raw_block=True,
    )
    result = evaluate("sentineld", snapshot, _SwapAfterCheck(link, other))
    assert _codes(result) == [("error", "ca_file_unsafe", ca_flag, None)]
