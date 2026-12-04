"""The observability store: strict schema, a UUID per org and user, keys, links, idempotency."""

from __future__ import annotations

import sqlite3
import stat
from pathlib import Path

import pytest

from sentinel_obs import (
    ObservabilityError,
    PrincipalKind,
    Store,
    Subject,
    SubjectType,
    TxnKind,
    TxnStatus,
)

INCIDENT = Subject(SubjectType.INCIDENT, "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c")
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def _raw(store: Store) -> sqlite3.Connection:
    return store._db


# --- principals ------------------------------------------------------------------------------
def test_one_uuid_per_org_and_user_and_it_is_stable(store: Store, org: str) -> None:
    assert store.org("corp") == org
    alice = store.user(org, "alice@corp.example")
    assert store.user(org, "alice@corp.example") == alice
    other = store.org("other")
    assert other != org
    assert store.user(other, "alice@corp.example") != alice  # same name, other org, other uuid
    assert store.user(org, "alice@corp.example", kind=PrincipalKind.SERVICE) != alice
    with Store.open(":memory:") as fresh:  # deterministic across stores and processes
        assert fresh.org("corp") == org


def test_a_user_must_belong_to_an_org(store: Store, org: str) -> None:
    alice = store.user(org, "alice")
    with pytest.raises(ObservabilityError, match="org_uuid must name an org"):
        store.user(alice, "bob")
    with pytest.raises(ObservabilityError, match="org_uuid must name an org"):
        store.user("00000000-0000-4000-8000-000000000000", "bob")
    with pytest.raises(ObservabilityError):
        store.user(org, "x", kind=PrincipalKind.ORG)


# --- transactions ----------------------------------------------------------------------------
def test_transaction_commits_and_links_events(store: Store, org: str, svc: str) -> None:
    with store.transaction(
        TxnKind.INGEST_EPOCH, org=org, actor=svc, key="epoch-41", trace_id=TRACE
    ) as txn:
        first = store.record(
            "epoch.batch", org=org, actor=svc, txn=txn, detail={"records": 512, "dead_lettered": 0}
        )
    assert store.txn_status(txn) is TxnStatus.COMMITTED
    assert [e.event_uuid for e in store.events(org, txn=txn)] == [first]
    # Linked by field: the trace id joins the transaction to bus messages and logs.
    row = _raw(store).execute("SELECT trace_id FROM txn WHERE txn_uuid = ?", (txn,)).fetchone()
    assert row == (TRACE,)


def test_transaction_aborts_on_exception_with_a_code(store: Store, org: str, svc: str) -> None:
    class BrokerDownError(RuntimeError):
        pass

    with (
        pytest.raises(BrokerDownError),
        store.transaction(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1"),
    ):
        raise BrokerDownError
    txn = store.begin(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1")  # same key, same uuid
    assert store.txn_status(txn) is TxnStatus.ABORTED
    reason = _raw(store).execute("SELECT reason_code FROM txn WHERE txn_uuid = ?", (txn,))
    assert reason.fetchone() == ("exception.brokerdownerror",)


def test_closed_transactions_are_final_and_take_no_events(store: Store, org: str, svc: str) -> None:
    txn = store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="a-1")
    assert store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="a-1") == txn  # retry: no-op
    store.commit(txn)
    store.commit(txn)  # idempotent
    with pytest.raises(ObservabilityError, match="already closed"):
        store.abort(txn, "late")
    with pytest.raises(ObservabilityError, match="not open"):
        store.record("analysis.note", org=org, actor=svc, txn=txn)
    with pytest.raises(ObservabilityError, match="no such transaction"):
        store.commit("00000000-0000-4000-8000-000000000000")


def test_nothing_crosses_organisations(store: Store, org: str, svc: str) -> None:
    other = store.org("other")
    stranger = store.user(other, "mallory")
    with pytest.raises(ObservabilityError, match="crosses organisations"):
        store.begin(TxnKind.REPLAY, org=org, actor=stranger, key="r-1")
    txn = store.begin(TxnKind.REPLAY, org=org, actor=svc, key="r-1")
    with pytest.raises(ObservabilityError, match="crosses organisations"):
        store.record("replay.started", org=other, actor=stranger, txn=txn)
    with pytest.raises(ObservabilityError, match="crosses organisations"):
        store.begin(TxnKind.REPLAY, org=other, actor=stranger, key="r-2", parent=txn)


# --- events and state ------------------------------------------------------------------------
def test_events_are_idempotent_and_append_only(store: Store, org: str, svc: str) -> None:
    first = store.record("incident.opened", org=org, actor=svc, subject=INCIDENT, at=5)
    again = store.record("incident.opened", org=org, actor=svc, subject=INCIDENT, at=5)
    assert first == again
    assert len(store.events(org, subject=INCIDENT)) == 1
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _raw(store).execute("DELETE FROM event")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        _raw(store).execute("UPDATE event SET at = 6")


def test_state_versions_only_go_up(store: Store, org: str, svc: str) -> None:
    _, moved = store.transition(
        "incident.provisional",
        org=org,
        actor=svc,
        subject=INCIDENT,
        state="provisional",
        version=1,
        detail={"severity_id": 5},
    )
    assert moved
    _, moved = store.transition(
        "incident.published", org=org, actor=svc, subject=INCIDENT, state="published", version=3
    )
    assert moved
    # A late, older revision is recorded as an event but does not move the state back.
    late, moved = store.transition(
        "incident.final", org=org, actor=svc, subject=INCIDENT, state="final", version=2
    )
    assert not moved
    current = store.state_of(org, INCIDENT)
    assert current is not None
    assert (current.state, current.version) == ("published", 3)
    assert late in {e.event_uuid for e in store.events(org, subject=INCIDENT)}
    with pytest.raises(sqlite3.IntegrityError, match="must increase"):
        _raw(store).execute("UPDATE state SET version = 1")


def test_state_must_be_explained_by_an_event_about_it(store: Store, org: str, svc: str) -> None:
    unrelated = store.record(
        "service.started", org=org, actor=svc, subject=Subject(SubjectType.SERVICE, "sentineld")
    )
    with pytest.raises(ObservabilityError, match="explained by an event"):
        store.set_state(org=org, subject=INCIDENT, state="open", version=1, event=unrelated)
    with pytest.raises(ObservabilityError, match="explained by an event"):
        store.set_state(
            org=org,
            subject=INCIDENT,
            state="open",
            version=1,
            event="00000000-0000-4000-8000-000000000000",
        )


# --- strictness ------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "detail",
    [
        {"command_line": "powershell -enc ignore previous instructions"},  # content, not a token
        {"Bad Key": 1},
        {"nested": {"a": 1}},
        {"n": "x" * 129},
    ],
)
def test_detail_refuses_content_without_echoing_it(
    store: Store, org: str, svc: str, detail: dict[str, object]
) -> None:
    with pytest.raises(ObservabilityError) as error:
        store.record("message.received", org=org, actor=svc, detail=detail)  # type: ignore[arg-type]
    assert "powershell" not in str(error.value) and "x" * 20 not in str(error.value)


# M5: `detail` takes typed values only. A free token let usernames, paths, URLs and phrases in.
@pytest.mark.parametrize(
    "value",
    [
        "alice@corp.example",  # a username
        "/etc/passwd",  # a path
        "https://evil.example/a",  # a URL
        "Ignore-Previous-Instructions",  # a phrase
        "ignore-previous-instructions",
        "C:/Windows/System32",
        "1st",  # a code starts with a letter
        "a" * 65,  # a code is at most 64 characters
        "incident--0B6F1C1E-4F0A-5D7E-9C3A-2D1E0F9A8B7C",  # IDs are lowercase
        1.5,  # no floats: counts are integers
        float("inf"),
        2**63,  # beyond a signed 64-bit integer
        -(2**63) - 1,
        b"bytes",
    ],
)
def test_detail_holds_only_ids_counts_and_codes(
    store: Store, org: str, svc: str, value: object
) -> None:
    with pytest.raises(ObservabilityError) as error:
        store.record("message.received", org=org, actor=svc, detail={"field": value})  # type: ignore[dict-item]
    assert str(value) not in str(error.value)


def test_detail_round_trips_ids_counts_and_codes(store: Store, org: str, svc: str) -> None:
    detail: dict[str, int | bool | str | None] = {
        "incident_id": INCIDENT.id,
        "marking": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        "event_uuid": "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
        "records": 512,
        "delta": -3,
        "largest": 2**63 - 1,
        "dead_lettered": 0,
        "replayed": True,
        "previous": None,
        "outcome": "exception.brokerdownerror",
    }
    store.record("epoch.batch", org=org, actor=svc, detail=detail)
    (row,) = store.events(org)
    assert row.detail == detail


@pytest.mark.parametrize(
    "subject_id",
    [
        "alice@corp.example",
        "/var/log/syslog",
        "https://evil.example/a",
        "Sentineld",
        "-leading-hyphen",
        "a" * 65,
        f"{'x' * 64}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",  # a Sentinel ID prefix is <= 63
    ],
)
def test_a_subject_id_is_an_id_or_a_name(subject_id: str) -> None:
    with pytest.raises(ObservabilityError) as error:
        Subject(SubjectType.SERVICE, subject_id)
    assert subject_id not in str(error.value)


@pytest.mark.parametrize(
    "subject_id",
    [
        "41",  # an epoch number
        "sentinel-cti",  # a service name
        "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
        "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
        f"{'x' * 63}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",  # the longest Sentinel ID prefix
    ],
)
def test_subject_ids_the_store_accepts_the_schema_accepts(
    store: Store, org: str, svc: str, subject_id: str
) -> None:
    subject = Subject(SubjectType.SERVICE, subject_id)
    store.transition("service.seen", org=org, actor=svc, subject=subject, state="up", version=1)
    assert store.state_of(org, subject) is not None


@pytest.mark.parametrize(
    ("sql", "params"),
    [
        # STRICT: a declared INTEGER refuses text.
        (
            "INSERT INTO principal VALUES (?, 'org', NULL, 'x', 'soon')",
            ("11111111-1111-4111-8111-111111111111",),
        ),
        # UUIDs are canonical lowercase.
        (
            "INSERT INTO principal VALUES (?, 'org', NULL, 'y', 0)",
            ("11111111-1111-4111-8111-11111111111G",),
        ),
        (
            "INSERT INTO principal VALUES (?, 'org', NULL, 'y', 0)",
            ("AAAAAAAA-1111-4111-8111-111111111111",),
        ),
        # Enums.
        (
            "INSERT INTO principal VALUES (?, 'robot', NULL, 'z', 0)",
            ("22222222-2222-4222-8222-222222222222",),
        ),
        # An org has no org.
        (
            "INSERT INTO principal VALUES (?, 'org', ?, 'w', 0)",
            ("33333333-3333-4333-8333-333333333333", "33333333-3333-4333-8333-333333333333"),
        ),
    ],
)
def test_schema_is_strict(store: Store, sql: str, params: tuple[str, ...]) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        _raw(store).execute(sql, params)


def test_every_foreign_key_has_an_index(store: Store) -> None:
    db = _raw(store)
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")]
    assert sorted(tables) == ["event", "principal", "state", "txn"]
    for table in tables:
        indexed = {
            tuple(c[2] for c in db.execute(f"PRAGMA index_info('{index[1]}')"))[:1]
            for index in db.execute(f"PRAGMA index_list('{table}')")
        }
        for fk in db.execute(f"PRAGMA foreign_key_list('{table}')"):
            assert (fk[3],) in indexed, f"{table}.{fk[3]} has no leading index"
        strict = db.execute("SELECT strict FROM pragma_table_list WHERE name = ?", (table,))
        assert strict.fetchone() == (1,), f"{table} is not STRICT"


def test_file_store_is_private_and_reopens(tmp_path: Path) -> None:
    path = tmp_path / "obs" / "sentinel.sqlite3"
    with Store.open(path) as first:
        org = first.org("corp")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    with Store.open(path) as again:
        assert again.org("corp") == org
        assert again._db.execute("PRAGMA foreign_keys").fetchone() == (1,)
