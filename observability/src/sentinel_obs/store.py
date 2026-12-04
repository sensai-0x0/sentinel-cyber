"""Writer and reader for the observability store (`schema.sql`).

The store tracks *state elements* (incidents, epochs, checkpoints, publishes, ...) and the
*transactions* and *events* that move them. It is lightweight on purpose: one SQLite file, the
standard library only, four tables.

Granularity: one row per transaction, per state change and per notable event, never one per
pipeline record. The hot path batches; this store records what each batch did.

Nothing here holds event content. Event `detail` takes IDs, counts and codes only, and is refused
otherwise. Error messages never echo a value.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from importlib.resources import files
from pathlib import Path

SCHEMA_VERSION = 1
# UUIDv5 namespace for every identifier this store derives. Fixed forever: changing it renames
# every principal, transaction and event.
NAMESPACE = uuid.UUID("01504bfc-1fd4-4569-8b8a-332f46dfc87e")

_TOKEN = re.compile(r"[A-Za-z0-9_.:/@-]{1,128}")
_DETAIL_KEY = re.compile(r"[a-z][a-z0-9_]{0,63}")
_EVENT_TYPE = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_.]+")
_STATE = re.compile(r"[a-z0-9_]{1,32}")
_REASON = re.compile(r"[a-z0-9_.-]{1,64}")
_TRACE = re.compile(r"[0-9a-f]{32}")
_NAME_MAX = 128
_DETAIL_MAX_BYTES = 4096

Scalar = int | float | bool | str | None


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


@dataclass(frozen=True, slots=True)
class Subject:
    """A tracked element: its type and its own identifier (an incident ID, an epoch number, ...)."""

    type: SubjectType
    id: str

    def __post_init__(self) -> None:
        _check(_TOKEN, self.id, "subject id")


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


def _check(pattern: re.Pattern[str], value: str, field: str) -> None:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ObservabilityError(f"{field} is not in the allowed form")


def _detail_json(detail: Mapping[str, Scalar] | None) -> str:
    """IDs, counts and codes only: flat, short, token-safe strings. Never event content."""
    detail = detail or {}
    for key, value in detail.items():
        _check(_DETAIL_KEY, key, "detail key")
        if isinstance(value, str):
            _check(_TOKEN, value, f"detail[{key}]")
        elif value is not None and not isinstance(value, int | float | bool):
            raise ObservabilityError(f"detail[{key}] must be a number, bool, token or null")
    text = json.dumps(dict(sorted(detail.items())), separators=(",", ":"), allow_nan=False)
    if len(text.encode()) > _DETAIL_MAX_BYTES:
        raise ObservabilityError("detail is too large")
    return text


class Store:
    """One connection to the store. Not thread-safe: give each thread or process its own."""

    def __init__(self, connection: sqlite3.Connection, *, now_ms: Callable[[], int]) -> None:
        self._db = connection
        self._now = now_ms

    # --- lifecycle -------------------------------------------------------------------------
    @classmethod
    def open(cls, path: Path | str, *, now_ms: Callable[[], int] = wall_clock_ms) -> Store:
        """Open (and create or migrate) the store. `":memory:"` gives a private in-memory store."""
        memory = str(path) == ":memory:"
        if not memory:
            target = Path(path)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.touch(mode=0o600, exist_ok=True)
        connection = sqlite3.connect(str(path), isolation_level=None)
        for pragma in (
            "PRAGMA foreign_keys = ON",
            "PRAGMA trusted_schema = OFF",
            "PRAGMA busy_timeout = 5000",
            *(() if memory else ("PRAGMA journal_mode = WAL", "PRAGMA synchronous = NORMAL")),
        ):
            connection.execute(pragma)
        store = cls(connection, now_ms=now_ms)
        store._migrate()
        return store

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _migrate(self) -> None:
        (version,) = self._db.execute("PRAGMA user_version").fetchone()
        if version == SCHEMA_VERSION:
            return
        if version != 0:
            raise ObservabilityError(
                f"store schema version {version} is not {SCHEMA_VERSION}; migrate it first"
            )
        schema = files("sentinel_obs").joinpath("schema.sql").read_text(encoding="utf-8")
        self._db.executescript(f"BEGIN IMMEDIATE;\n{schema}\nCOMMIT;")

    @contextmanager
    def _atomic(self) -> Iterator[None]:
        """One SQL transaction for several statements; rolled back on any error."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _write(self, sql: str, params: tuple[object, ...]) -> int:
        try:
            return self._db.execute(sql, params).rowcount
        except sqlite3.IntegrityError as error:
            # SQLite constraint messages name columns and our trigger texts, never values.
            raise ObservabilityError(f"rejected by the store: {error}") from None

    # --- principals: one UUID per org and per user or service ------------------------------
    def org(self, name: str) -> str:
        """The org's UUID, created on first use. The same name always gives the same UUID."""
        _check(_TOKEN, name, "org name")
        org_uuid = derive_uuid("principal", PrincipalKind.ORG, name)
        self._write(
            "INSERT INTO principal (principal_uuid, kind, org_uuid, name, created_at) "
            "VALUES (?, 'org', NULL, ?, ?) ON CONFLICT (principal_uuid) DO NOTHING",
            (org_uuid, name, self._now()),
        )
        return org_uuid

    def user(self, org: str, name: str, *, kind: PrincipalKind = PrincipalKind.USER) -> str:
        """A user's (or service's) UUID inside an org, created on first use."""
        if kind is PrincipalKind.ORG:
            raise ObservabilityError("use org() for organisations")
        _check(_TOKEN, name, "user name")
        user_uuid = derive_uuid("principal", kind, org, name)
        self._write(
            "INSERT INTO principal (principal_uuid, kind, org_uuid, name, created_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (principal_uuid) DO NOTHING",
            (user_uuid, kind.value, org, name, self._now()),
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
        and key always give the same transaction UUID, so a retried begin is a no-op."""
        _check(_TOKEN, key, "transaction key")
        if trace_id is not None:
            _check(_TRACE, trace_id, "trace id")
        txn_uuid = derive_uuid("txn", org, kind, key)
        self._write(
            "INSERT INTO txn (txn_uuid, org_uuid, actor_uuid, parent_txn_uuid, kind, trace_id, "
            "started_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (txn_uuid) DO NOTHING",
            (txn_uuid, org, actor, parent, kind.value, trace_id, self._now()),
        )
        return txn_uuid

    def commit(self, txn: str) -> None:
        self._close(txn, TxnStatus.COMMITTED, None)

    def abort(self, txn: str, reason_code: str) -> None:
        _check(_REASON, reason_code, "reason code")
        self._close(txn, TxnStatus.ABORTED, reason_code)

    def _close(self, txn: str, status: TxnStatus, reason: str | None) -> None:
        changed = self._write(
            "UPDATE txn SET status = ?, reason_code = ?, ended_at = max(started_at, ?) "
            "WHERE txn_uuid = ? AND status = 'open'",
            (status.value, reason, self._now(), txn),
        )
        if changed == 0:
            row = self._db.execute("SELECT status FROM txn WHERE txn_uuid = ?", (txn,)).fetchone()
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
        """`with store.transaction(...) as txn:` commits on success, aborts on an exception
        (reason code `exception.<type>`) and re-raises."""
        txn = self.begin(kind, org=org, actor=actor, key=key, trace_id=trace_id, parent=parent)
        try:
            yield txn
        except Exception as error:
            reason = re.sub(r"[^a-z0-9_]", "_", type(error).__name__.lower())[:54]
            self.abort(txn, f"exception.{reason}")
            raise
        self.commit(txn)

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
        moment = self._now() if at is None else at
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
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ObservabilityError("version must be a positive integer")
        changed = self._write(
            "INSERT INTO state (org_uuid, subject_type, subject_id, state, version, "
            "last_event_uuid, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (org_uuid, subject_type, subject_id) DO UPDATE SET "
            "state = excluded.state, version = excluded.version, "
            "last_event_uuid = excluded.last_event_uuid, updated_at = excluded.updated_at "
            "WHERE excluded.version > state.version",
            (org, subject.type.value, subject.id, state, version, event, self._now()),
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
        rows = self._db.execute(f"{sql} ORDER BY at, event_uuid", params).fetchall()
        return [
            EventRow(
                event_uuid=r[0],
                type=r[1],
                actor_uuid=r[2],
                txn_uuid=r[3],
                subject=Subject(SubjectType(r[4]), r[5]) if r[4] is not None else None,
                at=r[6],
                detail=json.loads(r[7]),
            )
            for r in rows
        ]

    def txn_status(self, txn: str) -> TxnStatus | None:
        row = self._db.execute("SELECT status FROM txn WHERE txn_uuid = ?", (txn,)).fetchone()
        return None if row is None else TxnStatus(row[0])
