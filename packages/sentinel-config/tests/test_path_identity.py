"""The restricted-path check and the open see the same file (ADR 0015 §3, §4).

A path is checked for restricted_ground_truth, then opened. If it is swapped in between, the
handle's (st_dev, st_ino) no longer matches what was checked, and the file is refused.
"""

from __future__ import annotations

from sentinel_config import (
    ENV_FLAG,
    FileKind,
    MemoryFile,
    MemoryOpener,
    OpenedFile,
    PathCheck,
    Snapshot,
    evaluate,
)

TOKEN = "/run/secrets/opencti_token"  # noqa: S105 - a fixture path
PASSWORD = "/run/secrets/rabbitmq_password"  # noqa: S105 - a fixture path
LABELS = "/data/restricted_ground_truth/labels"


def _file(data: bytes) -> MemoryFile:
    return MemoryFile(kind=FileKind.REGULAR, mode=0o400, data=data)


class _SwappingOpener(MemoryOpener):
    """Checks TOKEN as the harmless file, then opens the restricted one: a swapped link."""

    def open(self, path: str) -> OpenedFile:
        return super().open(LABELS if path == TOKEN else path)


def _snapshot() -> Snapshot:
    return Snapshot(
        (
            (ENV_FLAG, "test"),
            ("OPENCTI_URL", "https://opencti.example"),
            ("RABBITMQ_USERNAME", "sentinel-cti"),
            ("RABBITMQ_PASSWORD_FILE", PASSWORD),
            ("OPENCTI_TOKEN_FILE", TOKEN),
        ),
        raw_block=True,
    )


FILES = {TOKEN: _file(b"opaque\n"), PASSWORD: _file(b"opaque\n"), LABELS: _file(b"labels\n")}


def test_unswapped_path_is_read() -> None:
    assert evaluate("sentinel-cti", _snapshot(), MemoryOpener(FILES)).findings == ()


def test_swap_between_check_and_open_is_secret_file_unsafe() -> None:
    result = evaluate("sentinel-cti", _snapshot(), _SwappingOpener(FILES))
    assert [f.as_tuple() for f in result.findings] == [
        ("error", "secret_file_unsafe", "OPENCTI_TOKEN", None)
    ]
    assert "OPENCTI_TOKEN" not in result.values


def test_inspect_reports_identity_and_restriction() -> None:
    opener = MemoryOpener(FILES)
    checked = opener.inspect(TOKEN)
    assert checked == PathCheck(restricted=False, identity=opener.open(TOKEN).stat().identity)
    assert opener.inspect(LABELS).restricted is True
    assert opener.inspect("/absent") == PathCheck(restricted=False, identity=None)
