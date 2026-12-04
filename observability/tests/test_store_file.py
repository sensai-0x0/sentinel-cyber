"""The store file: private, never through a link, the expected schema only, created once."""

from __future__ import annotations

import contextlib
import errno
import os
import sqlite3
import stat
import threading
from collections.abc import Callable, Iterator
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest

from sentinel_obs import MAX_INT, SCHEMA_VERSION, ObservabilityError, PrincipalKind, Store

Bare = Callable[[Path], sqlite3.Connection]


@contextlib.contextmanager
def _umask(mask: int) -> Iterator[None]:
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _create(path: Path) -> str:
    with Store.open(path) as created:
        return created.org("corp")


# --- M3 (1): directories, links, owner and mode ------------------------------------------------
def test_every_missing_parent_directory_is_created_private(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b" / "c" / "sentinel.sqlite3"
    with _umask(0o022):
        _create(path)
    for directory in (tmp_path / "a", tmp_path / "a" / "b", tmp_path / "a" / "b" / "c"):
        assert _mode(directory) == 0o700, directory.name
    assert _mode(path) == 0o600


def test_a_symlinked_store_file_is_refused(tmp_path: Path, db_path: Path) -> None:
    real = tmp_path / "elsewhere.sqlite3"
    _create(real)
    db_path.parent.mkdir(mode=0o700)
    db_path.symlink_to(real)
    with pytest.raises(ObservabilityError, match="symbolic link"):
        Store.open(db_path)


def test_a_dangling_symlink_is_refused_and_nothing_is_created(
    tmp_path: Path, db_path: Path
) -> None:
    target = tmp_path / "planted.sqlite3"
    db_path.parent.mkdir(mode=0o700)
    db_path.symlink_to(target)
    with pytest.raises(ObservabilityError, match="symbolic link"):
        Store.open(db_path)
    assert not target.exists()


def test_a_wider_file_and_its_wal_and_shm_are_narrowed(db_path: Path) -> None:
    _create(db_path)
    db_path.chmod(0o644)
    wal, shm = Path(f"{db_path}-wal"), Path(f"{db_path}-shm")
    for sidecar in (wal, shm):
        sidecar.touch(mode=0o644)
        sidecar.chmod(0o644)
    with Store.open(db_path):
        for path in (db_path, wal, shm):
            assert _mode(path) == 0o600, path.name


def test_a_symlinked_wal_is_refused(tmp_path: Path, db_path: Path) -> None:
    _create(db_path)
    Path(f"{db_path}-wal").symlink_to(tmp_path / "planted-wal")
    with pytest.raises(ObservabilityError, match="symbolic link"):
        Store.open(db_path)


def test_a_file_owned_by_someone_else_is_refused(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _create(db_path)
    owner = db_path.stat().st_uid
    monkeypatch.setattr(os, "geteuid", lambda: owner + 1)
    with pytest.raises(ObservabilityError, match="owned by this user"):
        Store.open(db_path)


def test_a_directory_others_can_write_is_refused(db_path: Path) -> None:
    _create(db_path)
    db_path.parent.chmod(0o770)
    with pytest.raises(ObservabilityError, match="writable by others"):
        Store.open(db_path)


# --- M3 (2): the schema on disk is exactly the expected one ----------------------------------
@pytest.mark.parametrize(
    "forgery",
    [
        "DROP TRIGGER event_append_only_update",  # a rule quietly removed
        "CREATE TABLE extra (x INTEGER) STRICT",  # something added
        "CREATE TRIGGER wipe AFTER INSERT ON event BEGIN SELECT 1; END",
        "DROP INDEX event_by_type",
    ],
)
def test_a_forged_schema_is_refused(db_path: Path, bare: Bare, forgery: str) -> None:
    _create(db_path)
    bare(db_path).execute(forgery)
    with pytest.raises(ObservabilityError, match="schema does not match"):
        Store.open(db_path)


# Re-review M-1: only SQLite's own statistics tables are ignored, not anything named like them.
@pytest.mark.parametrize(
    ("kind", "name", "sql"),
    [
        (
            "trigger",
            "sqlite_stat_x",
            "CREATE TRIGGER sqlite_stat_x BEFORE INSERT ON event BEGIN SELECT RAISE(IGNORE); END",
        ),
        ("index", "sqlite_stat1_idx", "CREATE INDEX sqlite_stat1_idx ON event (at)"),
    ],
)
def test_an_object_disguised_as_a_statistics_table_is_refused(
    db_path: Path, bare: Bare, kind: str, name: str, sql: str
) -> None:
    _create(db_path)
    raw = bare(db_path)
    raw.execute("PRAGMA writable_schema = ON")
    raw.execute(
        "INSERT INTO sqlite_schema VALUES (?, ?, 'event', 0, ?)",
        (kind, name, sql),
    )
    raw.close()
    with pytest.raises(ObservabilityError, match="schema does not match"):
        Store.open(db_path)


def test_real_statistics_tables_are_allowed(db_path: Path, bare: Bare) -> None:
    org = _create(db_path)
    bare(db_path).execute("ANALYZE")
    with Store.open(db_path) as store:
        assert store.org("corp") == org


# Re-review round 3, Low-4: a table under a statistics name is ignored only if it is exactly what
# ANALYZE writes. Anything else is a place to hide data.
@pytest.mark.parametrize(
    ("name", "sql"),
    [
        ("sqlite_stat2", "CREATE TABLE sqlite_stat2(secret_label TEXT, password TEXT)"),
        ("sqlite_stat3", "CREATE TABLE sqlite_stat3(tbl,idx,neq,nlt,ndlt,sample)"),
        ("sqlite_stat1", "CREATE TABLE sqlite_stat1(tbl,idx,stat,exfil)"),
        ("sqlite_stat4", "CREATE TABLE sqlite_stat4(tbl,idx,stat)"),
    ],
)
def test_a_table_disguised_as_statistics_is_refused(
    db_path: Path, bare: Bare, name: str, sql: str
) -> None:
    _create(db_path)
    raw = bare(db_path)
    raw.execute("CREATE TABLE planted (a, b, c, d, e, f)")
    raw.execute("INSERT INTO planted VALUES ('hidden', 'data', 1, 2, 3, 4)")
    raw.execute("PRAGMA writable_schema = ON")
    raw.execute(
        "UPDATE sqlite_schema SET name = ?, tbl_name = ?, sql = ? WHERE name = 'planted'",
        (name, name, sql),
    )
    raw.close()
    with pytest.raises(ObservabilityError, match="schema does not match"):
        Store.open(db_path)


def test_a_virtual_table_named_like_statistics_is_refused(db_path: Path, bare: Bare) -> None:
    _create(db_path)
    raw = bare(db_path)
    raw.execute("PRAGMA writable_schema = ON")
    raw.execute(
        "INSERT INTO sqlite_schema VALUES ('table', 'sqlite_stat1', 'sqlite_stat1', 0, "
        "'CREATE VIRTUAL TABLE sqlite_stat1 USING nosuchmodule(x)')"
    )
    raw.close()
    with pytest.raises(ObservabilityError):
        Store.open(db_path)


def test_a_foreign_database_is_refused(db_path: Path) -> None:
    db_path.parent.mkdir(mode=0o700)
    with contextlib.closing(sqlite3.connect(db_path)) as other:
        other.execute("CREATE TABLE notes (body TEXT)")
    db_path.chmod(0o600)
    with pytest.raises(ObservabilityError, match="not an empty"):
        Store.open(db_path)


@pytest.mark.parametrize("old", [1, 2, 3])
def test_an_unreleased_older_store_is_refused_not_upgraded(
    db_path: Path, bare: Bare, old: int
) -> None:
    _create(db_path)
    bare(db_path).execute(f"PRAGMA user_version = {old}")
    with pytest.raises(ObservabilityError, match=f"version {old} has no migration"):
        Store.open(db_path)


def test_an_unknown_version_is_refused(db_path: Path, bare: Bare) -> None:
    _create(db_path)
    bare(db_path).execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(ObservabilityError, match="schema version"):
        Store.open(db_path)


# --- M3 (3): two processes opening a fresh file do not race ----------------------------------
def test_two_stores_opening_a_new_file_do_not_race(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both openers read the schema version, then wait for each other before writing: the worst
    interleaving. Reading the version outside the write lock lets both try to create the schema."""
    barrier = threading.Barrier(2)

    class Racing(sqlite3.Connection):
        def execute(self, sql: str, *args: Any) -> sqlite3.Cursor:
            cursor = super().execute(sql, *args)
            if sql.strip().upper() == "PRAGMA USER_VERSION":
                with contextlib.suppress(threading.BrokenBarrierError):
                    barrier.wait(timeout=1)
            return cursor

    connect = sqlite3.connect

    def racing_connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        return connect(*args, **kwargs, factory=Racing)

    monkeypatch.setattr(sqlite3, "connect", racing_connect)
    errors: list[BaseException] = []
    orgs: list[str] = []

    def opener() -> None:
        try:
            orgs.append(_create(db_path))
        except BaseException as error:  # noqa: BLE001 - collected and asserted below
            errors.append(error)

    threads = [threading.Thread(target=opener) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(set(orgs)) == 1


def test_many_stores_opening_new_files_at_once_all_succeed(tmp_path: Path) -> None:
    """Switching a fresh file to WAL from two connections at once can fail with SQLITE_BUSY
    without the busy handler being called; the store retries it."""
    errors: list[BaseException] = []
    for attempt in range(25):
        path = tmp_path / str(attempt) / "sentinel.sqlite3"

        def opener(path: Path = path) -> None:
            try:
                _create(path)
            except BaseException as error:  # noqa: BLE001 - collected and asserted below
                errors.append(error)

        threads = [threading.Thread(target=opener) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert errors == []


def _racing_open(monkeypatch: pytest.MonkeyPatch, exclusive_wins: int) -> list[str]:
    """Make the file vanish for the plain open and exist for the exclusive create, as if another
    opener created it in between, `exclusive_wins` times; then behave normally."""
    real_open = os.open
    calls: list[str] = []

    def fake_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith(".sqlite3") and len(calls) < 2 * exclusive_wins:
            calls.append("exclusive" if flags & os.O_EXCL else "plain")
            if flags & os.O_EXCL:
                raise FileExistsError(errno.EEXIST, "File exists")
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fake_open)
    return calls


def test_an_opener_that_loses_the_create_race_opens_the_winners_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _racing_open(monkeypatch, exclusive_wins=3)
    _create(tmp_path / "sentinel.sqlite3")
    assert calls == ["plain", "exclusive"] * 3


def test_a_file_that_keeps_appearing_and_vanishing_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _racing_open(monkeypatch, exclusive_wins=1_000)
    with pytest.raises(ObservabilityError, match="kept appearing and vanishing"):
        Store.open(tmp_path / "sentinel.sqlite3")


def test_the_schema_file_sets_the_version_the_code_expects() -> None:
    schema = files("sentinel_obs").joinpath("schema.sql").read_text(encoding="utf-8")
    assert f"PRAGMA user_version = {SCHEMA_VERSION};" in schema


# --- re-review L-1: rows that break the rules ----------------------------------------------------
def _plant_bad_event(raw: sqlite3.Connection, subject_id: str) -> None:
    """What a writer that drops a trigger and ignores CHECKs can leave behind."""
    (trigger,) = raw.execute("SELECT sql FROM sqlite_schema WHERE name = 'event_insert'").fetchone()
    raw.execute("DROP TRIGGER event_insert")
    raw.execute("PRAGMA ignore_check_constraints = ON")
    raw.execute(
        "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, subject_type, subject_id, at) "
        "SELECT '1b1b1b1b-1b1b-4b1b-8b1b-1b1b1b1b1b1b', org_uuid, principal_uuid, "
        "'service.seen', 'service', ?, 0 FROM principal WHERE kind = 'service' LIMIT 1",
        (subject_id,),
    )
    raw.execute("PRAGMA ignore_check_constraints = OFF")
    raw.execute(trigger)


def test_a_file_whose_rows_break_a_check_is_refused(db_path: Path, bare: Bare) -> None:
    with Store.open(db_path) as store:
        org = store.org("corp")
        store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
    _plant_bad_event(bare(db_path), "/etc/passwd")
    with pytest.raises(ObservabilityError, match="integrity check") as error:
        Store.open(db_path)
    assert "/etc/passwd" not in str(error.value)


def test_events_skips_and_counts_a_row_it_cannot_read(
    db_path: Path, bare: Bare, caplog: pytest.LogCaptureFixture
) -> None:
    with Store.open(db_path) as store:
        org = store.org("corp")
        svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
        good = store.record("service.started", org=org, actor=svc, at=1)
        _plant_bad_event(bare(db_path), "/etc/passwd")  # written by another process after open
        assert [row.event_uuid for row in store.events(org)] == [good]
        assert store.unreadable_events == 1
    assert "/etc/passwd" not in caplog.text


def _plant_detail(
    raw: sqlite3.Connection, number: int, detail: str, at: int = 0, kind: str = "service.seen"
) -> None:
    """A row that meets every CHECK (so the file still opens) but breaks the trigger-only rules on
    `detail` or the clock: what a writer that drops `event_insert` can leave behind."""
    (trigger,) = raw.execute("SELECT sql FROM sqlite_schema WHERE name = 'event_insert'").fetchone()
    raw.execute("DROP TRIGGER event_insert")
    try:
        raw.execute(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, at, detail) "
            "SELECT ?, org_uuid, principal_uuid, ?, ?, ? "
            "FROM principal WHERE kind = 'service' LIMIT 1",
            (f"1d1d1d1d-1d1d-4d1d-8d1d-{number:012d}", kind, at, detail),
        )
    finally:
        raw.execute(trigger)


_BAD_DETAILS = [
    '{"password":"Hunter2 rm -rf /","nested":{"token":"x"},"f":1.5e308,"g":1e999}',
    '{"nested":{"marking":"x"}}',
    '{"outcome":1.5}',
    '{"outcome":"Hunter2"}',
    '{"outcome":"ok","outcome":"x"}',
    '{"outcome": "ok"}',
    '{"records":1,"outcome":"ok"}',
    '{"records":99999999999999999999999}',
    '{"records":NaN}',
]


@pytest.mark.parametrize("detail", _BAD_DETAILS)
def test_events_skips_a_detail_only_triggers_would_refuse(
    db_path: Path, bare: Bare, caplog: pytest.LogCaptureFixture, detail: str
) -> None:
    with Store.open(db_path) as store:
        org = store.org("corp")
        svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
        good = store.record("service.started", org=org, actor=svc, at=1)
    with contextlib.suppress(sqlite3.Error):  # some are refused by the CHECK: nothing to read
        _plant_detail(bare(db_path), 1, detail)
    with Store.open(db_path) as store:
        assert [row.event_uuid for row in store.events(org)] == [good]
        planted = bare(db_path).execute("SELECT count(*) FROM event").fetchone()[0] - 1
        assert store.unreadable_events == planted
    for secret in ("Hunter2", "token", "password"):
        assert secret not in caplog.text


def test_events_skips_a_row_out_of_form_written_after_open(db_path: Path, bare: Bare) -> None:
    with Store.open(db_path) as store:
        org = store.org("corp")
        store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
        raw = bare(db_path)
        raw.execute("PRAGMA ignore_check_constraints = ON")
        _plant_detail(raw, 2, "{}", at=-5)
        _plant_detail(raw, 3, "{}", at=MAX_INT + 1)
        _plant_detail(raw, 4, "{}", kind="Not A Type")
        assert store.events(org) == []
        assert store.unreadable_events == 3
