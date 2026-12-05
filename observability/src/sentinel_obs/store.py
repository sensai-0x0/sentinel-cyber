"""Writer and reader for the observability store (`schema.sql`).

The store tracks *state elements* (incidents, epochs, checkpoints, publishes, ...) and the
*transactions* and *events* that move them. It is lightweight on purpose: one SQLite file, the
standard library only, four tables.

Granularity: one row per transaction, per state change and per notable event, never one per
pipeline record. The hot path batches; this store records what each batch did.

Nothing here holds event content. Event `detail` is a flat object under a closed vocabulary of
keys (`DETAIL_KEYS`), each taking one kind of value: an id (a UUID or a Sentinel ID,
`<prefix>--<uuid>`), a count (an integer), a code (dotted lowercase words, no digits) or a flag;
anything else is refused. These forms bound what fits, they do not judge meaning: a code can still
spell a word, and a UUID-shaped value could carry 128 bits of anything. Each subject type
has its own id form (`Subject`), so an indicator (an address, a hash, a domain) cannot pass as an
id. Principal names and transaction keys are identities, not content: short tokens without spaces.
The schema enforces the same forms for any writer. Error messages never echo a value.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import re
import sqlite3
import stat
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType

SCHEMA_VERSION = 4
# No migration to version 4: version 1 enforced its rules only in the Python writer, and versions
# 2 and 3 allowed subject ids and detail keys and values that version 4 refuses, so their rows
# might not meet it. None was released (no service wrote to them). Such a file is refused.
_UNMIGRATED_VERSIONS = frozenset({1, 2, 3})
# The highest time (epoch ms) and state version: 2**53 - 1, exact in JSON and JavaScript, and
# far from SQLite's 2**63 - 1. A state at MAX_INT can never move again: version numbers belong to
# the writer that owns the subject, which counts up from 1.
MAX_INT = 2**53 - 1
# UUIDv5 namespace for every identifier this store derives. Fixed forever: changing it renames
# every principal, transaction and event.
NAMESPACE = uuid.UUID("01504bfc-1fd4-4569-8b8a-332f46dfc87e")

_log = logging.getLogger(__name__)

# An identity (an org, user or service name) or a transaction key: a short token, no spaces. Not
# content: it names who acted or what work it was. Stored for principals; hashed for keys.
_NAME = re.compile(r"[A-Za-z0-9_.:/@-]{1,128}")
_UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# A Sentinel ID, `<prefix>--<uuid>` (`incident--...`, `marking-definition--...`).
_SENTINEL_ID_PATTERN = rf"[a-z][a-z0-9-]{{0,62}}--{_UUID_PATTERN}"
_UUID = re.compile(_UUID_PATTERN)
_SENTINEL_ID = re.compile(_SENTINEL_ID_PATTERN)
_EPOCH_ID = re.compile(r"[0-9]{1,20}")
_SERVICE_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
# Twelve hex digits in a row look like (part of) a hash. Refused in a service id and a Sentinel
# ID's prefix, and as hex letters in a code (codes have no digits).
_HEX_RUN = re.compile(r"[0-9a-f]{12}")
# A code: dotted lowercase words (`exception.timeout`), 1 to 64 characters. No digits or hyphens,
# so no address, hash or hostname with a number in it.
_CODE = re.compile(r"[a-z_]+(?:\.[a-z_]+)*")
_CODE_MAX = 64
_INT64_MIN, _INT64_MAX = -(2**63), 2**63 - 1
_EVENT_TYPE = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_.]+")
_STATE = re.compile(r"[a-z0-9_]{1,32}")
_REASON = re.compile(r"[a-z0-9_.-]{1,64}")
_TRACE = re.compile(r"[0-9a-f]{32}")
_DETAIL_MAX_BYTES = 4096
_BUSY_TIMEOUT_MS = 5000
# The only objects the schema check ignores: the statistics tables ANALYZE writes, exactly as it
# writes them (name, and SQL with whitespace normalised). sqlite_stat2 and sqlite_stat3 are no
# longer written by SQLite, so they are never ignored.
_STATISTICS_TABLES = {
    "sqlite_stat1": "CREATE TABLE sqlite_stat1(tbl,idx,stat)",
    "sqlite_stat4": "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)",
}
_FILE_MODE = 0o600
# Open-or-create rounds before giving up; each lost round means another opener created the file.
_CREATE_ATTEMPTS = 8
_DIR_MODE = 0o700

# A detail value: what `DETAIL_KEYS` allows for its key. No floats.
Scalar = int | bool | str | None


class DetailKind(StrEnum):
    ID = "id"  # a lowercase UUID or a Sentinel ID
    COUNT = "count"  # a 64-bit integer
    CODE = "code"  # dotted lowercase words, no digits, no hyphens, no 12 hex letters in a row
    FLAG = "flag"  # true or false


# The only keys `detail` takes, each with the one kind of value it holds (or null). A closed
# vocabulary, not a denylist: a key that names a secret, a label, a host or a hash is simply not
# here. schema.sql lists the same keys; adding one is a schema change (plan 0007 §6.5 logs these).
DETAIL_KEYS: Mapping[str, DetailKind] = MappingProxyType(
    {
        "analysis_id": DetailKind.ID,
        "bundle_id": DetailKind.ID,
        "dataset_id": DetailKind.ID,
        "event_id": DetailKind.ID,
        "finding_id": DetailKind.ID,
        "incident_id": DetailKind.ID,
        "log_id": DetailKind.ID,
        "marking_id": DetailKind.ID,
        "message_id": DetailKind.ID,
        "txn_id": DetailKind.ID,
        "attempt": DetailKind.COUNT,
        "bytes": DetailKind.COUNT,
        "dead_lettered": DetailKind.COUNT,
        "delta": DetailKind.COUNT,
        "duration_ms": DetailKind.COUNT,
        "epoch": DetailKind.COUNT,
        "events": DetailKind.COUNT,
        "findings": DetailKind.COUNT,
        "incidents": DetailKind.COUNT,
        "published": DetailKind.COUNT,
        "records": DetailKind.COUNT,
        "redelivered": DetailKind.COUNT,
        "retried": DetailKind.COUNT,
        "revisions": DetailKind.COUNT,
        "severity_id": DetailKind.COUNT,
        "skipped": DetailKind.COUNT,
        "version": DetailKind.COUNT,
        "kind": DetailKind.CODE,
        "outcome": DetailKind.CODE,
        "reason": DetailKind.CODE,
        "severity": DetailKind.CODE,
        "stage": DetailKind.CODE,
        "status": DetailKind.CODE,
        "partial": DetailKind.FLAG,
        "provisional": DetailKind.FLAG,
        "replayed": DetailKind.FLAG,
    }
)


class ObservabilityError(ValueError):
    """A write was refused. The message names the field, never its value."""


class PrincipalKind(StrEnum):
    ORG = "org"
    USER = "user"
    SERVICE = "service"


class TxnKind(StrEnum):
    INGEST_EPOCH = "ingest_epoch"
    PUBLISH = "publish"
    ANALYSIS = "analysis"
    REPLAY = "replay"
    DATASET_CHECK = "dataset_check"


class TxnStatus(StrEnum):
    OPEN = "open"
    COMMITTED = "committed"
    ABORTED = "aborted"


class SubjectType(StrEnum):
    INCIDENT = "incident"
    EPOCH = "epoch"
    CHECKPOINT = "checkpoint"
    MESSAGE = "message"
    PUBLISH = "publish"
    ANALYSIS = "analysis"
    DATASET = "dataset"
    SERVICE = "service"


# The id form of each subject type; every other type (incident, checkpoint, publish, analysis,
# dataset) takes a Sentinel ID. schema.sql checks the same forms.
_SUBJECT_ID_FORMS: dict[SubjectType, re.Pattern[str]] = {
    SubjectType.EPOCH: _EPOCH_ID,
    SubjectType.MESSAGE: _UUID,
    SubjectType.SERVICE: _SERVICE_ID,
}


@dataclass(frozen=True, slots=True)
class Subject:
    """A tracked element: its type and its own identifier, in the form of its type: an epoch is
    its number (digits), a message its UUID, a service its name (`[a-z][a-z0-9-]{0,63}`, no 12
    hex digits in a row; the store also requires a registered service of the org), and everything
    else a Sentinel ID (`incident--<uuid>`)."""

    type: SubjectType
    id: str

    def __post_init__(self) -> None:
        try:
            subject_type = SubjectType(self.type)
        except ValueError:
            raise ObservabilityError("subject type is not known") from None
        form = _SUBJECT_ID_FORMS.get(subject_type, _SENTINEL_ID)
        _check(form, self.id, f"{subject_type} id")
        if form is _SENTINEL_ID and not _is_sentinel_id(self.id):
            raise ObservabilityError(f"{subject_type} id is not in the allowed form")
        if subject_type is SubjectType.SERVICE and _HEX_RUN.search(self.id):
            raise ObservabilityError("service id looks like a hash, not a name")


@dataclass(frozen=True, slots=True)
class StateRow:
    subject: Subject
    state: str
    version: int
    last_event_uuid: str
    updated_at: int


@dataclass(frozen=True, slots=True)
class EventRow:
    event_uuid: str
    type: str
    actor_uuid: str
    txn_uuid: str | None
    subject: Subject | None
    at: int
    detail: dict[str, Scalar]


def derive_uuid(*parts: str) -> str:
    """A deterministic UUIDv5 from parts, so the same fact always gets the same identifier."""
    return str(uuid.uuid5(NAMESPACE, "\x1f".join(parts)))


def wall_clock_ms() -> int:
    return time.time_ns() // 1_000_000


def _check_int(value: object, field: str, low: int) -> int:
    """An exact `int` (not a bool, not a float) from `low` to `MAX_INT`."""
    if type(value) is not int or not low <= value <= MAX_INT:
        raise ObservabilityError(f"{field} must be an integer from {low} to {MAX_INT}")
    return value


def _check(pattern: re.Pattern[str], value: str, field: str) -> None:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ObservabilityError(f"{field} is not in the allowed form")


def _is_sentinel_id(value: str) -> bool:
    """`<prefix>--<uuid>`, and the prefix (a type name) holds no hash."""
    return bool(_SENTINEL_ID.fullmatch(value)) and not _HEX_RUN.search(value[:-38])


def _is_code(value: str) -> bool:
    return (
        len(value) <= _CODE_MAX
        and bool(_CODE.fullmatch(value))
        and not re.search("[a-f]{12}", value)
    )


def _check_detail_value(key: str, kind: DetailKind, value: object) -> None:
    """`key` is from the vocabulary, so naming it echoes nothing."""
    if value is None:
        return
    match kind:
        case DetailKind.FLAG:
            ok = type(value) is bool
        case DetailKind.COUNT:
            ok = type(value) is int and _INT64_MIN <= value <= _INT64_MAX
        case DetailKind.ID:
            ok = isinstance(value, str) and bool(_UUID.fullmatch(value) or _is_sentinel_id(value))
        case DetailKind.CODE:
            ok = isinstance(value, str) and _is_code(value)
    if not ok:
        raise ObservabilityError(f"detail[{key}] must be null or a {kind.value}")


def _detail_json(detail: Mapping[str, Scalar] | None) -> str:
    """Known keys with ids, counts, codes and flags only (`DETAIL_KEYS`). Never event content.
    The text is canonical (sorted keys, minified), as the schema requires."""
    items = list((detail or {}).items())  # read once: what is checked is what is stored
    for key, value in items:
        kind = DETAIL_KEYS.get(key) if isinstance(key, str) else None
        if kind is None:
            raise ObservabilityError("detail key is not in the vocabulary (DETAIL_KEYS)")
        _check_detail_value(key, kind, value)
    flat = dict(items)
    if len(flat) != len(items):
        raise ObservabilityError("detail has a repeated key")
    text = json.dumps(dict(sorted(flat.items())), separators=(",", ":"), allow_nan=False)
    if "\\" in text:  # no JSON escapes, as the schema requires
        raise ObservabilityError("detail must not contain a backslash (a JSON escape)")
    if len(text.encode()) > _DETAIL_MAX_BYTES:
        raise ObservabilityError("detail is too large")
    return text


def _schema_statements() -> list[str]:
    """`schema.sql`, one statement at a time (never `executescript`, which commits first)."""
    script = files("sentinel_obs").joinpath("schema.sql").read_text(encoding="utf-8")
    statements: list[str] = []
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            statements.append(pending.strip())
            pending = ""
    leftover = [s for s in pending.splitlines() if s.strip() and not s.lstrip().startswith("--")]
    if leftover:
        raise ObservabilityError("schema.sql ends with an incomplete statement")
    return statements


def _schema_of(db: sqlite3.Connection) -> tuple[tuple[str, str, str, str], ...]:
    """Every object in `sqlite_schema`, its SQL with whitespace normalised. Only `sqlite_stat1`
    and `sqlite_stat4`, exactly as `ANALYZE` creates them (planner hints only), are ignored; any
    other object, whatever its name or SQL, is compared like everything else."""
    rows = db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
    ).fetchall()
    return tuple(
        (kind, name, table, " ".join((sql or "").split()))
        for kind, name, table, sql in rows
        if not (
            kind == "table"
            and table == name
            and _STATISTICS_TABLES.get(name) == " ".join((sql or "").split())
        )
    )


@cache
def _expected_schema() -> tuple[tuple[str, str, str, str], ...]:
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as reference:
        for statement in _schema_statements():
            reference.execute(statement)
        return _schema_of(reference)


def _enable_wal(connection: sqlite3.Connection) -> None:
    """Switch to WAL. Two connections switching a fresh file at once can get SQLITE_BUSY without
    the busy handler being called, so retry for as long as the busy timeout would have waited."""
    deadline = time.monotonic() + _BUSY_TIMEOUT_MS / 1000
    while True:
        try:
            (mode,) = connection.execute("PRAGMA journal_mode = WAL").fetchone()
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY:
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
            continue
        if mode != "wal":
            raise ObservabilityError("the store file cannot use WAL")
        return


def _make_private_dirs(directory: Path) -> None:
    """Create every missing directory down to `directory`, each 0700 (narrowed further by the
    umask, never widened). `Path.mkdir(parents=True)` would give the intermediate ones the default
    mode."""
    missing: list[Path] = []
    current = directory
    while not current.exists() and not current.is_symlink() and current.parent != current:
        missing.append(current)
        current = current.parent
    for created in reversed(missing):
        with suppress(FileExistsError):  # made concurrently: it is checked when it is opened
            created.mkdir(mode=_DIR_MODE)


def _check_private_dir(fd: int) -> None:
    status = os.fstat(fd)
    if not stat.S_ISDIR(status.st_mode):
        raise ObservabilityError("the store directory is not a directory")
    if status.st_uid != os.geteuid():
        raise ObservabilityError("the store directory must be owned by this user")
    if status.st_mode & 0o022:
        raise ObservabilityError("the store directory must not be writable by others")


def _check_private_file(fd: int) -> None:
    """A regular file owned by this user with no other hard link; narrowed to 0600 if wider."""
    status = os.fstat(fd)
    if not stat.S_ISREG(status.st_mode):
        raise ObservabilityError("the store file is not a regular file")
    if status.st_uid != os.geteuid():
        raise ObservabilityError("the store file must be owned by this user")
    if status.st_nlink != 1:
        raise ObservabilityError("the store file must not have other hard links")
    mode = stat.S_IMODE(status.st_mode)
    if mode & ~_FILE_MODE:
        os.fchmod(fd, mode & _FILE_MODE)


def _open_or_create(name: str, dir_fd: int, flags: int, *, create: bool) -> int | None:
    """Open `name` if it exists, else create it exclusively; None if missing and not `create`.

    A plain O_CREAT racing other openers of a new file can fail with ENOENT on macOS (APFS), so
    the file is created only with O_EXCL, and an opener that loses the race opens the winner's."""
    for _ in range(_CREATE_ATTEMPTS):
        try:
            return os.open(name, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            if not create:
                return None
        try:
            return os.open(name, flags | os.O_CREAT | os.O_EXCL, _FILE_MODE, dir_fd=dir_fd)
        except FileExistsError:
            continue
    raise ObservabilityError("cannot open the store file: it kept appearing and vanishing")


def _open_private_file(name: str, dir_fd: int, *, create: bool) -> int | None:
    """Open `name` in the directory without following a symbolic link, and check it
    (`_check_private_file`). None if it does not exist and `create` is false."""
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = _open_or_create(name, dir_fd, flags, create=create)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ObservabilityError("the store file is a symbolic link; refusing it") from None
        raise ObservabilityError(f"cannot open the store file: {error.strerror}") from None
    if fd is None:
        return None
    try:
        _check_private_file(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


class _PrivateFile:
    """Holds the store file by descriptor, checked, while SQLite opens it by path; then checks that
    SQLite got the same file and narrows the `-wal` and `-shm` files it made or found."""

    _SIDECARS = ("-wal", "-shm")

    def __init__(self, target: Path) -> None:
        self._target = target
        self._dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self._fd: int | None = None
        try:
            _check_private_dir(self._dir_fd)
            self._fd = _open_private_file(target.name, self._dir_fd, create=True)
            self._check_sidecars()
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> _PrivateFile:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def check_opened(self) -> None:
        """SQLite opened the file by path: it must be the very file this descriptor holds."""
        if self._fd is None:
            raise ObservabilityError("the store file is not open")
        held = os.fstat(self._fd)
        try:
            opened = self._target.stat()
        except OSError:
            opened = None
        if opened is None or (opened.st_dev, opened.st_ino) != (held.st_dev, held.st_ino):
            raise ObservabilityError("the store file was replaced while it was being opened")
        self._check_sidecars()

    def _check_sidecars(self) -> None:
        for suffix in self._SIDECARS:
            fd = _open_private_file(self._target.name + suffix, self._dir_fd, create=False)
            if fd is not None:
                os.close(fd)

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._dir_fd >= 0:
            os.close(self._dir_fd)
            self._dir_fd = -1


def _event_row(r: tuple[object, ...]) -> EventRow:
    """A row back in the forms `record` writes, or ObservabilityError (ValueError). The rules on
    `detail` live in triggers, which `quick_check` does not re-run, so they are checked here with
    the writer's own code: the stored text must be exactly what `_detail_json` makes of it."""
    event_uuid, event_type, actor_uuid, txn_uuid, subject_type, subject_id, at, detail = r
    if not isinstance(detail, str) or not isinstance(event_type, str):
        raise ObservabilityError("unreadable event row")
    _check(_EVENT_TYPE, event_type, "event type")
    at_ms = _check_int(at, "at", 0)
    values = json.loads(detail)
    if not isinstance(values, dict) or _detail_json(values) != detail:
        raise ObservabilityError("unreadable event row")
    return EventRow(
        event_uuid=str(event_uuid),
        type=event_type,
        actor_uuid=str(actor_uuid),
        txn_uuid=None if txn_uuid is None else str(txn_uuid),
        subject=None
        if subject_type is None
        else Subject(SubjectType(str(subject_type)), str(subject_id)),
        at=at_ms,
        detail=values,
    )


class Store:
    """One connection to the store. Not thread-safe: give each thread or process its own."""

    def __init__(self, connection: sqlite3.Connection, *, now_ms: Callable[[], int]) -> None:
        self._db = connection
        self._now = now_ms
        self._unreadable_events = 0

    # --- lifecycle -------------------------------------------------------------------------
    @classmethod
    def open(cls, path: Path | str, *, now_ms: Callable[[], int] = wall_clock_ms) -> Store:
        """Open (and create) the store. `":memory:"` gives a private in-memory store.

        A file store is private and never reached through a link: missing directories are created
        0700; the directory must be owned by this user and not writable by others; the file (and
        its `-wal` and `-shm`) must be a regular file owned by this user, not a symbolic link, and
        is narrowed to 0600. The schema on disk must be exactly `schema.sql` at `SCHEMA_VERSION`;
        anything else (a forged, stale or foreign file) is refused."""
        if str(path) == ":memory:":
            return cls._connect(":memory:", now_ms=now_ms, wal=False)
        target = Path(path)
        _make_private_dirs(target.parent)
        with _PrivateFile(target) as private:
            store = cls._connect(str(target), now_ms=now_ms, wal=True)
            try:
                private.check_opened()
            except BaseException:
                store.close()
                raise
        return store

    @classmethod
    def _connect(cls, path: str, *, now_ms: Callable[[], int], wal: bool) -> Store:
        connection = sqlite3.connect(path, isolation_level=None)
        try:
            for pragma in (
                "PRAGMA foreign_keys = ON",
                "PRAGMA trusted_schema = OFF",
                f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}",
            ):
                connection.execute(pragma)
            if wal:
                _enable_wal(connection)
                connection.execute("PRAGMA synchronous = NORMAL")
            store = cls(connection, now_ms=now_ms)
            store._migrate()
        except sqlite3.DatabaseError as error:
            connection.close()
            raise ObservabilityError(f"cannot open the store: {type(error).__name__}") from None
        except BaseException:
            connection.close()
            raise
        return store

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _migrate(self) -> None:
        """Create the schema in a fresh file, or check the one there. All under one write lock
        (`BEGIN IMMEDIATE`), re-reading the version inside it, so two processes opening the same
        new file cannot both create the schema."""
        with self._atomic():
            (version,) = self._db.execute("PRAGMA user_version").fetchone()
            if version == 0:
                (objects,) = self._db.execute("SELECT count(*) FROM sqlite_schema").fetchone()
                if objects:
                    raise ObservabilityError("the file is not an empty store and has no version")
                for statement in _schema_statements():
                    self._db.execute(statement)
            elif version in _UNMIGRATED_VERSIONS:
                raise ObservabilityError(
                    f"store schema version {version} has no migration to {SCHEMA_VERSION}; "
                    "move the file aside and open a new store"
                )
            elif version != SCHEMA_VERSION:
                raise ObservabilityError(
                    f"store schema version {version} is not {SCHEMA_VERSION}; refusing to open it"
                )
            if _schema_of(self._db) != _expected_schema():
                raise ObservabilityError(
                    "the store schema does not match schema.sql; refusing a forged or stale file"
                )
            if version != 0:
                # An existing file: its rows must still meet every CHECK, NOT NULL and type. The
                # rules only triggers enforce (immutability, detail members) are not re-checked.
                (verdict,) = self._db.execute("PRAGMA quick_check(1)").fetchone()
                if verdict != "ok":
                    raise ObservabilityError(
                        "the store file fails its integrity check; refusing it"
                    )

    @contextmanager
    def _atomic(self) -> Iterator[None]:
        """One SQL transaction for several statements; rolled back on any error."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            if self._db.in_transaction:  # SQLite may already have rolled back
                self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _clock(self) -> int:
        return _check_int(self._now(), "the clock", 0)

    def _write(self, sql: str, params: tuple[object, ...]) -> int:
        try:
            return self._db.execute(sql, params).rowcount
        except sqlite3.IntegrityError as error:
            # SQLite constraint messages name columns and our trigger texts, never values.
            raise ObservabilityError(f"rejected by the store: {error}") from None

    # --- principals: one UUID per org and per user or service ------------------------------
    def org(self, name: str) -> str:
        """The org's UUID, created on first use. The same name always gives the same UUID."""
        _check(_NAME, name, "org name")
        org_uuid = derive_uuid("principal", PrincipalKind.ORG, name)
        self._write(
            "INSERT INTO principal (principal_uuid, kind, org_uuid, name, created_at) "
            "VALUES (?, 'org', NULL, ?, ?) ON CONFLICT (principal_uuid) DO NOTHING",
            (org_uuid, name, self._clock()),
        )
        return org_uuid

    def user(self, org: str, name: str, *, kind: PrincipalKind = PrincipalKind.USER) -> str:
        """A user's (or service's) UUID inside an org, created on first use."""
        if kind is PrincipalKind.ORG:
            raise ObservabilityError("use org() for organisations")
        _check(_NAME, name, "user name")
        user_uuid = derive_uuid("principal", kind, org, name)
        self._write(
            "INSERT INTO principal (principal_uuid, kind, org_uuid, name, created_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (principal_uuid) DO NOTHING",
            (user_uuid, kind.value, org, name, self._clock()),
        )
        return user_uuid

    # --- transactions ------------------------------------------------------------------------
    def begin(
        self,
        kind: TxnKind,
        *,
        org: str,
        actor: str,
        key: str,
        trace_id: str | None = None,
        parent: str | None = None,
    ) -> str:
        """Open a transaction. `key` names the work (e.g. the epoch number); the same org, kind
        and key always give the same transaction UUID, so a retried begin (same actor, trace id
        and parent) is a no-op. Reusing the key for different work is refused."""
        return self._begin(kind, org=org, actor=actor, key=key, trace_id=trace_id, parent=parent)[0]

    def _begin(
        self,
        kind: TxnKind,
        *,
        org: str,
        actor: str,
        key: str,
        trace_id: str | None,
        parent: str | None,
    ) -> tuple[str, bool]:
        """`begin`, and whether this call created the transaction (False: it already existed)."""
        _check(_NAME, key, "transaction key")
        if trace_id is not None:
            _check(_TRACE, trace_id, "trace id")
        txn_uuid = derive_uuid("txn", org, kind, key)
        with self._atomic():
            created = self._write(
                "INSERT INTO txn (txn_uuid, org_uuid, actor_uuid, parent_txn_uuid, kind, "
                "trace_id, started_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (txn_uuid) DO NOTHING",
                (txn_uuid, org, actor, parent, kind.value, trace_id, self._clock()),
            )
            stored = self._db.execute(
                "SELECT org_uuid, actor_uuid, parent_txn_uuid, kind, trace_id FROM txn "
                "WHERE txn_uuid = ?",
                (txn_uuid,),
            ).fetchone()
        if stored != (org, actor, parent, kind.value, trace_id):
            raise ObservabilityError("the transaction key is already used by different work")
        return txn_uuid, created == 1

    def commit(self, org: str, txn: str) -> None:
        """Commit `org`'s transaction. Committing it again is a no-op."""
        self._close(org, txn, TxnStatus.COMMITTED, None)

    def abort(self, org: str, txn: str, reason_code: str) -> None:
        """Abort `org`'s transaction with a reason code. Aborting it again is a no-op."""
        _check(_REASON, reason_code, "reason code")
        self._close(org, txn, TxnStatus.ABORTED, reason_code)

    def _close(self, org: str, txn: str, status: TxnStatus, reason: str | None) -> None:
        """Scoped to `org`: transaction UUIDs can be derived from (org, kind, key), so a
        transaction of another org is "no such transaction", never closed."""
        changed = self._write(
            "UPDATE txn SET status = ?, reason_code = ?, ended_at = max(started_at, ?) "
            "WHERE org_uuid = ? AND txn_uuid = ? AND status = 'open'",
            (status.value, reason, self._clock(), org, txn),
        )
        if changed == 0:
            row = self._db.execute(
                "SELECT status FROM txn WHERE org_uuid = ? AND txn_uuid = ?", (org, txn)
            ).fetchone()
            if row is None:
                raise ObservabilityError("no such transaction")
            if row[0] != status.value:
                raise ObservabilityError("transaction is already closed")

    @contextmanager
    def transaction(
        self,
        kind: TxnKind,
        *,
        org: str,
        actor: str,
        key: str,
        trace_id: str | None = None,
        parent: str | None = None,
    ) -> Iterator[str]:
        """`with store.transaction(...) as txn:` commits on success, aborts on any exception,
        including KeyboardInterrupt, SystemExit and CancelledError (reason code
        `exception.<type>`), and re-raises it, so a retry never resumes half-done work. The body
        runs only in a transaction this call created: a key whose transaction is already closed
        is refused, and one still open (left by a run that died without aborting, or begun by
        another caller) is aborted as `stale.open` and refused, both before the body runs. If the
        abort itself fails (the body closed the transaction), the body's exception still
        propagates, with a note."""
        txn, created = self._begin(
            kind, org=org, actor=actor, key=key, trace_id=trace_id, parent=parent
        )
        if not created:
            if self.txn_status(org, txn) is TxnStatus.OPEN:
                with suppress(ObservabilityError):  # closed meanwhile: refused all the same
                    self.abort(org, txn, "stale.open")
                raise ObservabilityError(
                    "the transaction was left open by an earlier run; it is now aborted"
                )
            raise ObservabilityError("transaction is already closed")
        try:
            yield txn
        except BaseException as error:  # re-raised below: an interrupt must not leave it open
            reason = re.sub(r"[^a-z0-9_]", "_", type(error).__name__.lower())[:54]
            try:
                self.abort(org, txn, f"exception.{reason}")
            except (ObservabilityError, sqlite3.Error):
                error.add_note("observability: the transaction could not be marked aborted")
            raise
        self.commit(org, txn)

    # --- events and state --------------------------------------------------------------------
    def record(
        self,
        event_type: str,
        *,
        org: str,
        actor: str,
        txn: str | None = None,
        subject: Subject | None = None,
        detail: Mapping[str, Scalar] | None = None,
        at: int | None = None,
    ) -> str:
        """Append an event and return its UUID. The UUID is derived from the event's content, so
        recording the same event again (re-delivery) is a no-op."""
        _check(_EVENT_TYPE, event_type, "event type")
        detail_json = _detail_json(detail)
        moment = self._clock() if at is None else _check_int(at, "at", 0)
        subject_type = subject.type.value if subject else None
        subject_id = subject.id if subject else None
        event_uuid = derive_uuid(
            "event",
            org,
            actor,
            event_type,
            txn or "",
            subject_type or "",
            subject_id or "",
            str(moment),
            detail_json,
        )
        self._write(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, txn_uuid, type, subject_type, "
            "subject_id, at, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (event_uuid) DO NOTHING",
            (
                event_uuid,
                org,
                actor,
                txn,
                event_type,
                subject_type,
                subject_id,
                moment,
                detail_json,
            ),
        )
        return event_uuid

    def set_state(
        self, *, org: str, subject: Subject, state: str, version: int, event: str
    ) -> bool:
        """Move a tracked element to `state`. Versions only go up: a write whose version is not
        above the stored one is ignored (returns False), so out-of-order delivery is safe."""
        _check(_STATE, state, "state")
        _check_int(version, "version", 1)
        changed = self._write(
            "INSERT INTO state (org_uuid, subject_type, subject_id, state, version, "
            "last_event_uuid, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (org_uuid, subject_type, subject_id) DO UPDATE SET "
            "state = excluded.state, version = excluded.version, "
            "last_event_uuid = excluded.last_event_uuid, updated_at = excluded.updated_at "
            "WHERE excluded.version > state.version",
            (org, subject.type.value, subject.id, state, version, event, self._clock()),
        )
        return changed > 0

    def transition(
        self,
        event_type: str,
        *,
        org: str,
        actor: str,
        subject: Subject,
        state: str,
        version: int,
        txn: str | None = None,
        detail: Mapping[str, Scalar] | None = None,
        at: int | None = None,
    ) -> tuple[str, bool]:
        """Record the event that moves `subject` and apply the new state, atomically."""
        with self._atomic():
            event = self.record(
                event_type, org=org, actor=actor, txn=txn, subject=subject, detail=detail, at=at
            )
            moved = self.set_state(
                org=org, subject=subject, state=state, version=version, event=event
            )
        return event, moved

    # --- reads -------------------------------------------------------------------------------
    def state_of(self, org: str, subject: Subject) -> StateRow | None:
        row = self._db.execute(
            "SELECT state, version, last_event_uuid, updated_at FROM state "
            "WHERE org_uuid = ? AND subject_type = ? AND subject_id = ?",
            (org, subject.type.value, subject.id),
        ).fetchone()
        return None if row is None else StateRow(subject, row[0], row[1], row[2], row[3])

    def events(
        self, org: str, *, subject: Subject | None = None, txn: str | None = None
    ) -> list[EventRow]:
        """Events of an org in time order, optionally for one subject or one transaction."""
        sql = (
            "SELECT event_uuid, type, actor_uuid, txn_uuid, subject_type, subject_id, at, detail "
            "FROM event WHERE org_uuid = ?"
        )
        params: list[object] = [org]
        if subject is not None:
            sql += " AND subject_type = ? AND subject_id = ?"
            params += [subject.type.value, subject.id]
        if txn is not None:
            sql += " AND txn_uuid = ?"
            params.append(txn)
        events: list[EventRow] = []
        skipped = 0
        for r in self._db.execute(f"{sql} ORDER BY at, event_uuid", params):
            try:
                events.append(_event_row(r))
            except (ValueError, TypeError):  # ObservabilityError and JSONDecodeError included
                skipped += 1  # written by a writer that broke the rules after this store opened
        if skipped:
            self._unreadable_events += skipped
            _log.warning("skipped unreadable event rows", extra={"skipped": skipped})
        return events

    @property
    def unreadable_events(self) -> int:
        """How many event rows `events()` has skipped since this store opened, because they do not
        meet the forms the store writes (only a writer that broke the rules can leave one)."""
        return self._unreadable_events

    def txn_status(self, org: str, txn: str) -> TxnStatus | None:
        """The status of a transaction of `org`; None if `org` has no such transaction."""
        row = self._db.execute(
            "SELECT status FROM txn WHERE org_uuid = ? AND txn_uuid = ?", (org, txn)
        ).fetchone()
        return None if row is None else TxnStatus(row[0])
