"""Reading a `<NAME>_FILE` secret, and checking a CA file (ADR 0015 §3, §4, Amendment 1).

1. open once, O_RDONLY | O_NONBLOCK | O_CLOEXEC, following symlinks (the opener);
2. fstat that handle: the very file the restricted-path check resolved (same st_dev, st_ino),
   a regular file; in test and prod no world bits, no group write, owned
   by root or the effective uid;
3. read at most 65 537 bytes from that handle; more than 64 KiB is refused;
4. valid UTF-8, no NUL or control character, not empty; one trailing newline is stripped.

Any failure is one outcome, refused, and says nothing about the content. The restricted-path
check runs before this, on the path.
"""

from __future__ import annotations

from typing import Final

from sentinel_config.files import FileKind, FileOpener, FileStat, OpenedFile, Owner
from sentinel_config.parsing import has_bad_char

MAX_SECRET_BYTES: Final = 64 * 1024
_READ_LIMIT: Final = MAX_SECRET_BYTES + 1
_WORLD_BITS: Final = 0o007
_GROUP_WRITE: Final = 0o020
_GROUP_OR_WORLD_WRITE: Final = 0o022


def _close(handle: OpenedFile) -> None:
    try:
        handle.close()
    except OSError:
        return  # the read already succeeded or failed; a close error changes neither


def _strict_mode_ok(st: FileStat) -> bool:
    return not st.mode & (_WORLD_BITS | _GROUP_WRITE) and st.owner is not Owner.OTHER


def _content(data: bytes) -> str | None:
    if len(data) > MAX_SECRET_BYTES:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    text = text.removesuffix("\n")
    if not text or has_bad_char(text):
        return None
    return text


def _same_file(st: FileStat, expected: tuple[int, int] | None) -> bool:
    """The handle is the file the path check resolved; nothing resolved matches nothing."""
    return expected is not None and st.identity == expected


def read_secret_file(
    opener: FileOpener, path: str, *, strict: bool, expected: tuple[int, int] | None
) -> str | None:
    """The secret, or None when the file is refused. `strict` adds the mode and owner checks;
    `expected` is the identity the restricted-path check saw."""
    if not path.startswith("/"):
        return None
    try:
        handle = opener.open(path)
    except OSError:
        return None
    try:
        st = handle.stat()
        if not _same_file(st, expected) or st.kind is not FileKind.REGULAR:
            return None
        if strict and not _strict_mode_ok(st):
            return None
        data = handle.read(_READ_LIMIT)
    except OSError:
        return None
    finally:
        _close(handle)
    return _content(data)


def ca_file_safe(opener: FileOpener, path: str, *, expected: tuple[int, int] | None) -> bool:
    """§3: a CA path names a regular file that is not group- or world-writable, and is the
    file the restricted-path check resolved."""
    try:
        handle = opener.open(path)
    except OSError:
        return False
    try:
        st = handle.stat()
    except OSError:
        return False
    finally:
        _close(handle)
    return (
        _same_file(st, expected)
        and st.kind is FileKind.REGULAR
        and not st.mode & _GROUP_OR_WORLD_WRITE
    )
