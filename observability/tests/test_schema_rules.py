"""The schema enforces the rules by itself, for any writer (review M4, M5).

Every write here goes through a bare connection: no `foreign_keys`, `recursive_triggers` off, none
of the Store's checks. That is what a future Rust writer or a script gets if it forgets them.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from sentinel_obs import (
    DETAIL_KEYS,
    ObservabilityError,
    PrincipalKind,
    Store,
    Subject,
    SubjectType,
    TxnKind,
)

Bare = Callable[[Path], sqlite3.Connection]
INCIDENT = Subject(SubjectType.INCIDENT, "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c")
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
OTHER_UUID = "99999999-9999-4999-8999-999999999999"


@dataclass(frozen=True)
class Seeded:
    org: str
    svc: str
    other_svc: str
    open_txn: str
    closed_txn: str
    event: str
    raw: sqlite3.Connection


@pytest.fixture
def seeded(db_path: Path, bare: Bare) -> Iterator[Seeded]:
    with Store.open(db_path) as store:
        org = store.org("corp")
        svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
        other_svc = store.user(org, "sentinel-cti", kind=PrincipalKind.SERVICE)
        closed = store.begin(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1", trace_id=TRACE)
        event = store.record("incident.opened", org=org, actor=svc, txn=closed, subject=INCIDENT)
        store.commit(org, closed)
        open_txn = store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="a-1", trace_id=TRACE)
        store.transition(
            "incident.published", org=org, actor=svc, subject=INCIDENT, state="published", version=3
        )
    yield Seeded(org, svc, other_svc, open_txn, closed, event, bare(db_path))


def _one(raw: sqlite3.Connection, sql: str, *params: object) -> tuple[object, ...]:
    row = raw.execute(sql, params).fetchone()
    assert row is not None
    return tuple(row)


# --- (1) immutable principals, transaction identity and state keys ---------------------------
@pytest.mark.parametrize(
    "assignment", ["name = 'renamed'", "kind = 'user'", "created_at = 0", "org_uuid = NULL"]
)
def test_a_principal_is_immutable(seeded: Seeded, assignment: str) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        seeded.raw.execute(
            f"UPDATE principal SET {assignment} WHERE principal_uuid = ?",  # noqa: S608
            (seeded.svc,),
        )


@pytest.mark.parametrize(
    "column",
    ["txn_uuid", "org_uuid", "actor_uuid", "parent_txn_uuid", "kind", "trace_id", "started_at"],
)
def test_the_identity_of_an_open_transaction_is_immutable(seeded: Seeded, column: str) -> None:
    value: object = {
        "txn_uuid": OTHER_UUID,
        "org_uuid": OTHER_UUID,
        "actor_uuid": seeded.other_svc,
        "parent_txn_uuid": seeded.closed_txn,
        "kind": "replay",
        "trace_id": "0af7651916cd43dd8448eb211c80319c",
        "started_at": 0,
    }[column]
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        seeded.raw.execute(
            f"UPDATE txn SET {column} = ? WHERE txn_uuid = ?",  # noqa: S608
            (value, seeded.open_txn),
        )
    # Closing it is still allowed.
    seeded.raw.execute(
        "UPDATE txn SET status = 'committed', ended_at = started_at WHERE txn_uuid = ?",
        (seeded.open_txn,),
    )


@pytest.mark.parametrize(
    "assignment",
    [
        "state = 'reopened'",  # no version change at all
        "updated_at = 0",
        "subject_id = 'incident--11111111-1111-4111-8111-111111111111', version = version + 1",
    ],
)
def test_every_state_update_must_raise_the_version_and_keep_the_key(
    seeded: Seeded, assignment: str
) -> None:
    with pytest.raises(sqlite3.IntegrityError, match=r"must increase|immutable"):
        seeded.raw.execute(f"UPDATE state SET {assignment}")  # noqa: S608


@pytest.mark.parametrize("table", ["principal", "txn", "state"])
def test_nothing_is_deleted_behind_the_foreign_keys_back(seeded: Seeded, table: str) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="never deleted"):
        seeded.raw.execute(f"DELETE FROM {table}")  # noqa: S608


# --- (2) REPLACE cannot rewrite history --------------------------------------------------------
def test_replace_cannot_rewrite_an_event(seeded: Seeded) -> None:
    seeded.raw.execute(
        "INSERT OR REPLACE INTO event SELECT event_uuid, org_uuid, actor_uuid, txn_uuid, type, "
        "subject_type, subject_id, at + 1, '{\"forged\":1}' FROM event WHERE event_uuid = ?",
        (seeded.event,),
    )
    assert _one(seeded.raw, "SELECT detail FROM event WHERE event_uuid = ?", seeded.event) == (
        "{}",
    )


def test_replace_cannot_reopen_a_transaction(seeded: Seeded) -> None:
    seeded.raw.execute(
        "INSERT OR REPLACE INTO txn (txn_uuid, org_uuid, actor_uuid, parent_txn_uuid, kind, "
        "status, trace_id, reason_code, started_at, ended_at) SELECT txn_uuid, org_uuid, "
        "actor_uuid, parent_txn_uuid, kind, 'open', trace_id, NULL, started_at, NULL FROM txn "
        "WHERE txn_uuid = ?",
        (seeded.closed_txn,),
    )
    assert _one(seeded.raw, "SELECT status FROM txn WHERE txn_uuid = ?", seeded.closed_txn) == (
        "committed",
    )


def test_replace_cannot_roll_a_state_back_but_can_move_it_forward(seeded: Seeded) -> None:
    replace = (
        "INSERT OR REPLACE INTO state SELECT org_uuid, subject_type, subject_id, ?, ?, "
        "last_event_uuid, updated_at FROM state"
    )
    seeded.raw.execute(replace, ("provisional", 1))
    assert _one(seeded.raw, "SELECT state, version FROM state") == ("published", 3)
    seeded.raw.execute(replace, ("published", 3))  # same version: a re-delivery, ignored
    seeded.raw.execute(replace, ("final", 4))
    assert _one(seeded.raw, "SELECT state, version FROM state") == ("final", 4)


def test_replace_cannot_swap_a_principal(seeded: Seeded) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="already taken"):
        seeded.raw.execute(
            "INSERT OR REPLACE INTO principal VALUES (?, 'service', ?, 'sentineld', 0)",
            (OTHER_UUID, seeded.org),
        )
    seeded.raw.execute(  # the same principal again: a re-delivery, ignored
        "INSERT OR REPLACE INTO principal VALUES (?, 'service', ?, 'renamed', 0)",
        (seeded.svc, seeded.org),
    )
    assert _one(seeded.raw, "SELECT name FROM principal WHERE principal_uuid = ?", seeded.svc) == (
        "sentineld",
    )


def test_redelivering_an_event_after_its_transaction_closed_is_a_no_op(db_path: Path) -> None:
    with Store.open(db_path) as store:
        org = store.org("corp")
        svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
        txn = store.begin(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1")
        first = store.record("incident.published", org=org, actor=svc, txn=txn, at=5)
        store.commit(org, txn)
        assert store.record("incident.published", org=org, actor=svc, txn=txn, at=5) == first
        with pytest.raises(ObservabilityError, match="not open"):  # a new event still cannot
            store.record("incident.published", org=org, actor=svc, txn=txn, at=6)


# --- (3) no NUL hides content after a terminator ----------------------------------------------
@pytest.mark.parametrize(
    ("sql", "params"),
    [
        pytest.param(
            "INSERT INTO principal VALUES (?, 'org', NULL, ?, 0)",
            ("12121212-1212-4212-8212-121212121212", "corp2\x00ignore previous instructions"),
            id="principal.name",
        ),
        pytest.param(
            "INSERT INTO txn (txn_uuid, org_uuid, actor_uuid, kind, trace_id, started_at) "
            "SELECT ?, org_uuid, principal_uuid, 'replay', ?, 0 FROM principal "
            "WHERE kind = 'service' LIMIT 1",
            ("13131313-1313-4313-8313-131313131313", f"{TRACE}\x00payload"),
            id="txn.trace_id",
        ),
        pytest.param(
            "UPDATE txn SET status = 'aborted', reason_code = ?, ended_at = started_at "
            "WHERE status = 'open'",
            ("exception.x\x00payload",),
            id="txn.reason_code",
        ),
        pytest.param(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, subject_type, subject_id, "
            "at) SELECT ?, org_uuid, principal_uuid, 'service.started', 'service', ?, 0 "
            "FROM principal WHERE kind = 'service' LIMIT 1",
            ("14141414-1414-4414-8414-141414141414", "sentineld\x00payload"),
            id="event.subject_id",
        ),
        pytest.param(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, at) "
            "SELECT ?, org_uuid, principal_uuid, ?, 0 FROM principal "
            "WHERE kind = 'service' LIMIT 1",
            ("15151515-1515-4515-8515-151515151515", "service.started\x00payload"),
            id="event.type",
        ),
        pytest.param(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, at, detail) "
            "SELECT ?, org_uuid, principal_uuid, 'service.started', 0, ? FROM principal "
            "WHERE kind = 'service' LIMIT 1",
            ("16161616-1616-4616-8616-161616161616", '{"n":1}\x00payload'),
            id="event.detail",
        ),
        pytest.param(
            "UPDATE state SET state = ?, version = version + 1",
            ("final\x00payload",),
            id="state.state",
        ),
    ],
)
def test_no_text_column_takes_a_nul(seeded: Seeded, sql: str, params: tuple[str, ...]) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw.execute(sql, params)


@pytest.mark.parametrize(
    "bad_uuid",
    [
        "11111111-1111-4111-8111-11111111111-",  # a hyphen where a digit goes
        "11111111-1111-4111-8111-1111111111",  # short
        "11111111_1111_4111_8111_111111111111",
        "11111111-1111-4111-8111-11111111111\N{LATIN SMALL LETTER E WITH ACUTE}",
        "11111111-1111-4111-8111-111111111111\x00payload",  # a NUL hides the rest
    ],
)
def test_uuids_are_exact(seeded: Seeded, bad_uuid: str) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw.execute("INSERT INTO principal VALUES (?, 'org', NULL, 'z', 0)", (bad_uuid,))


# --- M5: detail and subject ids are typed in the schema too ----------------------------------
_RAW_EVENT = (
    "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, subject_type, subject_id, at, "
    "detail) SELECT ?, org_uuid, principal_uuid, 'service.seen', ?, ?, 0, ? FROM principal "
    "WHERE kind = 'service' LIMIT 1"
)
_FRESH_UUID = "18181818-1818-4818-8818-181818181818"


@pytest.mark.parametrize(
    "detail",
    [
        '{"user":null}',  # not in the vocabulary
        '{"outcome":"alice@corp.example"}',
        '{"outcome":"/etc/passwd"}',
        '{"outcome":"ignore previous instructions"}',
        '{"records":1.5}',
        '{"records":1e3}',
        '{"records":{"a":1}}',
        '{"records":[1]}',
        '{"Records":1}',
        '{"outcome":"ok\\u0000hidden"}',  # a JSON escape decodes to NUL
        '{"outcome\\u0000hidden":1}',
        '{"records":1,"records":"/etc/passwd"}',  # a duplicate key
        '{"outcome":"' + "a" * 65 + '"}',
        # re-review round 3, Low-1: hashes and hosts in values; keys out of order
        '{"outcome":"d41d8cd98f00b204e9800998ecf8427e"}',
        '{"outcome":"c2.evil.example"}',
        '{"outcome":"abcdefabcdef"}',
        '{"records":"ok"}',
        '{"replayed":1}',
        '{"incident_id":"ok"}',
        '{"records":1,"outcome":"ok"}',
    ],
)
def test_the_schema_refuses_free_text_detail(seeded: Seeded, detail: str) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="detail"):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))


def test_the_schema_accepts_ids_counts_and_codes(seeded: Seeded) -> None:
    detail = (
        '{"delta":-3,"event_id":"0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",'
        '"incident_id":"incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",'
        '"outcome":"exception.timeout","partial":false,"records":512,"replayed":true,'
        '"version":null}'
    )
    seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))


@pytest.mark.parametrize(
    "subject_id",
    [
        "/etc/passwd",
        "alice@corp.example",
        "Sentineld",
        "a" * 65,
        "-x",
        f"{'x' * 64}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",  # prefix too long
        "9x--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c" + "0" * 30,
    ],
)
def test_the_schema_refuses_a_subject_id_that_is_not_an_id_or_a_name(
    seeded: Seeded, subject_id: str
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, "service", subject_id, "{}"))
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw.execute(
            "INSERT INTO state SELECT org_uuid, 'service', ?, 'up', 1, event_uuid, 0 FROM event "
            "LIMIT 1",
            (subject_id,),
        )


# The Python checks and the schema accept exactly the same strings.
_CANDIDATES = [
    "41",
    "sentineld",
    "sentinel-cti",
    "exception.timeout",
    "a",
    "a" * 64,
    "a" * 65,
    "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    "0B6F1C1E-4F0A-5D7E-9C3A-2D1E0F9A8B7C",
    "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    f"{'x' * 63}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    f"{'x' * 64}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    f"9{'x' * 62}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    f"{'x' * 30}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c_",
    "snake_case",
    "-x",
    "_x",
    ".x",
    "x y",
    "",
    "alice@corp.example",
    "/etc/passwd",
    "https://evil.example/a",
    "UPPER",
    "caf\N{LATIN SMALL LETTER E WITH ACUTE}",
    "tab\tbed",
    "line\n",
    # re-review L-2: indicators and the edges of the per-type forms
    "198.51.100.7",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "e3b0c44298fc1c14",
    "e3b0c44298fc1c1",
    "c2.evil-corp.example",
    "deadbeef",
    "0",
    "1" * 20,
    "1" * 21,
    "a" * 63 + "-",
    # re-review round 3, Low-1: code values are dotted words without digits or hex runs
    "d41d8cd98f00b204e9800998ecf8427e",
    "abcdefabcdef",
    "abcdefabcde",
    "x.abcdefabcdefx",
    "a.b",
    "a..b",
    "a.",
    "_",
    "a_",
    "exception.timeout",
    "c2.evil.example",
    "evil.example",
    "d41d8cd98f00b204e9800998ecf8427e--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    "x-abcdef012345--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
    "x-abcdef01234--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
]


@pytest.mark.parametrize("candidate", _CANDIDATES)
def test_the_store_and_the_schema_agree_on_subject_ids(seeded: Seeded, candidate: str) -> None:
    for number, subject_type in enumerate(SubjectType):
        try:
            Subject(subject_type, candidate)
        except ObservabilityError:
            store_ok = False
        else:
            store_ok = True
        event_uuid = f"1c1c1c1c-1c1c-4c1c-8c1c-{number:012d}"  # fresh: a repeat would be ignored
        if subject_type is SubjectType.SERVICE:  # a service subject must be a registered service
            with contextlib.suppress(sqlite3.IntegrityError):  # not a principal name: unregistered
                seeded.raw.execute(
                    "INSERT INTO principal VALUES (?, 'service', ?, ?, 0)",
                    ("1f1f1f1f-1f1f-4f1f-8f1f-1f1f1f1f1f1f", seeded.org, candidate),
                )
        try:
            seeded.raw.execute(_RAW_EVENT, (event_uuid, subject_type.value, candidate, "{}"))
        except sqlite3.IntegrityError:
            schema_ok = False
        else:
            schema_ok = True
        assert store_ok == schema_ok, subject_type


_VALUES: list[object] = [*_CANDIDATES, None, True, False, 0, -1, 2**63 - 1, 2**63, -(2**63), 1.5]


@pytest.mark.parametrize("candidate", _VALUES)
def test_the_store_and_the_schema_agree_on_detail_values(
    db_path: Path, seeded: Seeded, candidate: object
) -> None:
    with Store.open(db_path) as store:
        for number, key in enumerate(DETAIL_KEYS):  # every key, so every kind of value
            try:
                store.record(
                    "service.seen",
                    org=seeded.org,
                    actor=seeded.svc,
                    detail={key: candidate},  # type: ignore[dict-item]
                )
            except ObservabilityError:
                store_ok = False
            else:
                store_ok = True
            event_uuid = f"1e1e1e1e-1e1e-4e1e-8e1e-{number:012d}"  # fresh: a repeat is ignored
            try:
                seeded.raw.execute(_RAW_EVENT, (event_uuid, None, None, _compact({key: candidate})))
            except sqlite3.IntegrityError:
                schema_ok = False
            else:
                schema_ok = True
            assert store_ok == schema_ok, key


_KEYS = [
    *DETAIL_KEYS,
    "event_uuid",
    "marking",
    "user",
    "file",
    "host",
    "domain",
    "ip",
    "hash",
    "session",
    "cookie",
    "v",
    "opencti_token",
    "password",
    "passwd",
    "ground_truth",
    "is_attack",
    "api_key",
    "keys",
    "seed",
    "label",
    "indicator",
    "ioc",
    "malicious",
    "verdict",
    "secret_ref",
]


@pytest.mark.parametrize("key", _KEYS)
def test_the_store_and_the_schema_agree_on_detail_keys(
    db_path: Path, seeded: Seeded, key: str
) -> None:
    with Store.open(db_path) as store:
        try:
            store.record("service.seen", org=seeded.org, actor=seeded.svc, detail={key: None})
        except ObservabilityError:
            store_ok = False
        else:
            store_ok = True
    try:
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, _compact({key: None})))
    except sqlite3.IntegrityError:
        schema_ok = False
    else:
        schema_ok = True
    assert store_ok == schema_ok


@pytest.mark.parametrize(
    ("subject_type", "subject_id"),
    [
        ("epoch", "198.51.100.7"),
        ("service", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("service", "c2.evil-corp.example"),
        ("incident", "c2.evil-corp.example"),
        ("message", "41"),
        ("service", "md5-d41d8cd98f00b204e9800998ecf8427e"),
        ("service", "sha1-da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ("service", "gdeadbeefdeadbeefdeadbeef"),
        ("service", "deadbeefdeadbee"),
        ("incident", "xd41d8cd98f00b204e9800998ecf8427e--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c"),
    ],
)
def test_the_schema_refuses_an_indicator_as_a_subject_id(
    seeded: Seeded, subject_type: str, subject_id: str
) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, subject_type, subject_id, "{}"))


@pytest.mark.parametrize(
    "detail",
    [
        '{"opencti_token":"34098fce-860f-48ae-8e50-ebd3cc5e41da"}',
        '{"password":"hunter2"}',
        '{"ground_truth":"malicious","is_attack":true}',
    ],
)
def test_the_schema_refuses_detail_keys_that_name_secrets_or_labels(
    seeded: Seeded, detail: str
) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="detail"):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))


# Re-review round 3, Low-2: the service a subject names is a service principal of the same org.
@pytest.mark.parametrize("name", ["ip-203-0-113-5", "evil-example-com", "sentinel-x"])
def test_the_schema_refuses_an_unregistered_service_subject(seeded: Seeded, name: str) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="registered service"):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, "service", name, "{}"))


def test_the_schema_refuses_a_user_or_another_orgs_service_as_a_service_subject(
    seeded: Seeded,
) -> None:
    other_org = "1a2a3a4a-1a2a-4a2a-8a2a-000000000001"
    seeded.raw.execute("INSERT INTO principal VALUES (?, 'org', NULL, 'other', 0)", (other_org,))
    seeded.raw.execute(
        "INSERT INTO principal VALUES ('1a2a3a4a-1a2a-4a2a-8a2a-000000000002', 'service', ?, "
        "'elsewhere', 0)",
        (other_org,),
    )
    seeded.raw.execute(
        "INSERT INTO principal VALUES ('1a2a3a4a-1a2a-4a2a-8a2a-000000000003', 'user', ?, "
        "'alice', 0)",
        (seeded.org,),
    )
    in_corp = (  # explicitly in corp: _RAW_EVENT takes the first service's org
        "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, subject_type, subject_id, at) "
        "VALUES (?, ?, ?, 'service.seen', 'service', ?, 0)"
    )
    for name in ("elsewhere", "alice"):
        with pytest.raises(sqlite3.IntegrityError, match="registered service"):
            seeded.raw.execute(in_corp, (_FRESH_UUID, seeded.org, seeded.svc, name))
    seeded.raw.execute(in_corp, (_FRESH_UUID, seeded.org, seeded.svc, "sentinel-cti"))


# Re-review round 3, Info-2: no JSON escapes at all, so a key or value never decodes to something
# other than its text (an escaped key reads as a known key to json_each but not to every reader).
@pytest.mark.parametrize(
    "detail",
    [
        '{"outcome":"\\u0061"}',
        '{"\\u006futcome":"ok"}',
        '{"outcome":"a\\/b"}',
        '{"outcome":"\\\\"}',
        '{"outcome":"ok\\n"}',
    ],
)
def test_the_schema_refuses_a_backslash_in_detail(seeded: Seeded, detail: str) -> None:
    assert "\\" in detail
    with pytest.raises(sqlite3.IntegrityError, match="detail"):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))
    # The column CHECK refuses it by itself (so quick_check finds one on open), with no trigger.
    (trigger,) = _one(seeded.raw, "SELECT sql FROM sqlite_schema WHERE name = 'event_insert'")
    seeded.raw.execute("DROP TRIGGER event_insert")
    try:
        with pytest.raises(sqlite3.IntegrityError, match="instr"):
            seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))
    finally:
        seeded.raw.execute(str(trigger))


def _compact(detail: dict[str, object]) -> str:
    """The canonical form the Store writes (and the schema requires)."""
    return json.dumps(detail, separators=(",", ":"), sort_keys=True)


# Re-review Info: integers stay small and detail is canonical JSON with no repeated key.
@pytest.mark.parametrize(
    "detail",
    [
        '{"records":123456789012345678901234567890}',  # json_each still calls it an integer
        '{"records":9223372036854775808}',  # just past 64 bits
        '{"records":-9223372036854775809}',
        '{ "records":1}',  # padding
        '{"records" : 1}',
        '{"records":1,"records":2}',  # a repeated key: readers disagree on which one counts
        '{"delta":1,"records":2,"delta":3}',
        '{"records":1,"delta":2}',  # keys in order, as the Store writes them
    ],
)
def test_detail_is_canonical_with_small_integers(seeded: Seeded, detail: str) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="detail"):
        seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))


@pytest.mark.parametrize(
    "detail",
    [
        '{"delta":-9223372036854775808}',
        '{"bytes":9223372036854775807}',
        '{"delta":0,"records":0}',
        "{}",
    ],
)
def test_the_largest_integers_are_accepted(seeded: Seeded, detail: str) -> None:
    seeded.raw.execute(_RAW_EVENT, (_FRESH_UUID, None, None, detail))
