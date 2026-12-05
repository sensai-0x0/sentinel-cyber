"""The file opener (ADR 0015 §4, §9): every check on a secret or CA file runs on one handle.

`OsOpener` opens once with O_RDONLY | O_NONBLOCK | O_CLOEXEC, following symlinks, then `fstat`s
and reads that same descriptor, so a swapped symlink, a FIFO or /dev/zero can neither block
startup nor slip past a check. The restricted-path check runs before the open (`inspect`), on
the resolved path, and records that file's (st_dev, st_ino); the caller refuses a handle whose
identity differs, so a link swapped between the check and the open is caught too.
`MemoryOpener` is the same contract over an in-memory file system, for tests and for services'
own tests.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, Protocol

from sentinel_config._names import RESTRICTED_DIR

_OPEN_FLAGS: Final = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
_SYMLINK_HOPS: Final = 40  # as Linux's MAXSYMLINKS


class FileKind(StrEnum):
    REGULAR = "regular"
    FIFO = "fifo"
    DIRECTORY = "dir"
    CHAR_DEVICE = "char_device"
    SYMLINK = "symlink"  # only ever in a MemoryOpener's table; an open follows it
    OTHER = "other"


class Owner(StrEnum):
    ROOT = "root"
    EFFECTIVE_UID = "effective_uid"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class FileStat:
    """What fstat says about an open handle: its kind, permission bits, owner and identity."""

    kind: FileKind
    mode: int
    owner: Owner
    identity: tuple[int, int] | None = None  # (st_dev, st_ino)


@dataclass(frozen=True, slots=True)
class PathCheck:
    """A path before it is opened: under restricted_ground_truth once resolved, and the
    (st_dev, st_ino) of the file it resolved to (None when it resolved to nothing)."""

    restricted: bool
    identity: tuple[int, int] | None


class OpenedFile(Protocol):
    def stat(self) -> FileStat: ...

    def read(self, limit: int) -> bytes:
        """At most `limit` bytes from the start of the handle."""
        ...

    def close(self) -> None: ...


class FileOpener(Protocol):
    def open(self, path: str) -> OpenedFile:
        """Open once, following symlinks, without blocking. Raises OSError."""
        ...

    def inspect(self, path: str) -> PathCheck:
        """Resolve symlinks: restricted or not, and the identity of the file reached."""
        ...


def lexically_restricted(path: str) -> bool:
    return RESTRICTED_DIR in PurePosixPath(path).parts


# --- the real file system -------------------------------------------------------------------
def _kind(mode: int) -> FileKind:
    if stat.S_ISREG(mode):
        return FileKind.REGULAR
    if stat.S_ISFIFO(mode):
        return FileKind.FIFO
    if stat.S_ISDIR(mode):
        return FileKind.DIRECTORY
    if stat.S_ISCHR(mode):
        return FileKind.CHAR_DEVICE
    return FileKind.OTHER


class _OsFile:
    """One descriptor. `stat` and `read` both use it; the path is never looked up again."""

    __slots__ = ("_fd",)

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def stat(self) -> FileStat:
        st = os.fstat(self._fd)
        if st.st_uid == 0:
            owner = Owner.ROOT
        elif st.st_uid == os.geteuid():
            owner = Owner.EFFECTIVE_UID
        else:
            owner = Owner.OTHER
        return FileStat(_kind(st.st_mode), stat.S_IMODE(st.st_mode), owner, (st.st_dev, st.st_ino))

    def read(self, limit: int) -> bytes:
        chunks: list[bytes] = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(self._fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        os.close(self._fd)

    def __repr__(self) -> str:
        return "_OsFile(<open>)"


class OsOpener:
    """The real file system."""

    def open(self, path: str) -> OpenedFile:
        return _OsFile(os.open(path, _OPEN_FLAGS))

    def inspect(self, path: str) -> PathCheck:
        resolved = os.path.realpath(path)
        restricted = lexically_restricted(path) or lexically_restricted(resolved)
        try:
            st = os.stat(resolved)  # noqa: PTH116 - the identity the open must match
        except OSError:
            return PathCheck(restricted, None)
        return PathCheck(restricted, (st.st_dev, st.st_ino))


# --- an in-memory file system ----------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class MemoryFile:
    """A file as fstat would see it, or a symlink to `target`."""

    kind: FileKind
    mode: int = 0o400
    owner: Owner = Owner.ROOT
    data: bytes = field(default=b"", repr=False)
    target: str | None = None
    resolves_under_restricted: bool = False


class _MemoryHandle:
    __slots__ = ("_file", "_identity")

    def __init__(self, file: MemoryFile, identity: tuple[int, int]) -> None:
        self._file = file
        self._identity = identity

    def stat(self) -> FileStat:
        return FileStat(self._file.kind, self._file.mode, self._file.owner, self._identity)

    def read(self, limit: int) -> bytes:
        if self._file.kind is FileKind.CHAR_DEVICE:
            return b"\x00" * limit  # as /dev/zero: endless, so only the limit ends it
        return self._file.data[:limit]

    def close(self) -> None:
        return None


class MemoryOpener:
    """Paths map to MemoryFile entries; an absent path does not exist."""

    def __init__(self, files: Mapping[str, MemoryFile]) -> None:
        self._files: Mapping[str, MemoryFile] = MappingProxyType(dict(files))
        # Each path is its own inode, as distinct files are on one device.
        self._inodes = MappingProxyType({p: i + 1 for i, p in enumerate(sorted(self._files))})

    def _chain(self, path: str) -> list[tuple[str, MemoryFile | None]]:
        chain: list[tuple[str, MemoryFile | None]] = []
        current = path
        for _ in range(_SYMLINK_HOPS):
            entry = self._files.get(current)
            chain.append((current, entry))
            if entry is None or entry.kind is not FileKind.SYMLINK or entry.target is None:
                return chain
            current = entry.target
        raise OSError("too many levels of symbolic links")

    def open(self, path: str) -> OpenedFile:
        final, entry = self._chain(path)[-1]
        if entry is None or entry.kind is FileKind.SYMLINK:
            raise FileNotFoundError("no such file")
        return _MemoryHandle(entry, (0, self._inodes[final]))

    def inspect(self, path: str) -> PathCheck:
        try:
            chain = self._chain(path)
        except OSError:
            return PathCheck(lexically_restricted(path), None)
        restricted = any(
            lexically_restricted(p) or (e is not None and e.resolves_under_restricted)
            for p, e in chain
        )
        final, entry = chain[-1]
        exists = entry is not None and entry.kind is not FileKind.SYMLINK
        return PathCheck(restricted, (0, self._inodes[final]) if exists else None)

    def __repr__(self) -> str:
        return f"MemoryOpener(<{len(self._files)} files>)"
