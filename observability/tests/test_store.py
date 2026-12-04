"""The observability store: strict schema, a UUID per org and user, keys, links, idempotency."""

from __future__ import annotations

import asyncio
import sqlite3
import stat
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from sentinel_obs import (
    DETAIL_KEYS,
    MAX_INT,
    DetailKind,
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
_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"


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
    assert store.txn_status(org, txn) is TxnStatus.COMMITTED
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
    assert store.txn_status(org, txn) is TxnStatus.ABORTED
    reason = _raw(store).execute("SELECT reason_code FROM txn WHERE txn_uuid = ?", (txn,))
    assert reason.fetchone() == ("exception.brokerdownerror",)


def test_closed_transactions_are_final_and_take_no_events(store: Store, org: str, svc: str) -> None:
    txn = store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="a-1")
    assert store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="a-1") == txn  # retry: no-op
    store.commit(org, txn)
    store.commit(org, txn)  # idempotent
    with pytest.raises(ObservabilityError, match="already closed"):
        store.abort(org, txn, "late")
    with pytest.raises(ObservabilityError, match="not open"):
        store.record("analysis.note", org=org, actor=svc, txn=txn)
    with pytest.raises(ObservabilityError, match="no such transaction"):
        store.commit(org, "00000000-0000-4000-8000-000000000000")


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


# Re-review L-4: transaction UUIDs can be derived from (org, kind, key), so another org must not be
# able to close one.
def test_commit_and_abort_are_scoped_to_an_org(store: Store, org: str, svc: str) -> None:
    other = store.org("other")
    txn = store.begin(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1")
    with pytest.raises(ObservabilityError, match="no such transaction"):
        store.commit(other, txn)
    with pytest.raises(ObservabilityError, match="no such transaction"):
        store.abort(other, txn, "forged.close")
    assert store.txn_status(org, txn) is TxnStatus.OPEN
    store.commit(org, txn)
    assert store.txn_status(org, txn) is TxnStatus.COMMITTED


# L4 (5): a transaction's status is read inside an org.
def test_txn_status_is_scoped_to_an_org(store: Store, org: str, svc: str) -> None:
    txn = store.begin(TxnKind.REPLAY, org=org, actor=svc, key="r-1")
    assert store.txn_status(org, txn) is TxnStatus.OPEN
    assert store.txn_status(store.org("other"), txn) is None


# L4 (2): a key names one piece of work; reusing it for different work is refused, not ignored.
@pytest.mark.parametrize("change", ["actor", "trace_id", "parent", "no_trace_id"])
def test_begin_refuses_a_key_reused_for_different_work(
    store: Store, org: str, svc: str, change: str
) -> None:
    parent = store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="parent")
    args: dict[str, str | None] = {"actor": svc, "trace_id": TRACE, "parent": parent}
    txn = store.begin(TxnKind.PUBLISH, org=org, key="pub-1", **args)  # type: ignore[arg-type]
    assert store.begin(TxnKind.PUBLISH, org=org, key="pub-1", **args) == txn  # type: ignore[arg-type]
    match change:
        case "actor":
            args["actor"] = store.user(org, "sentinel-cti", kind=PrincipalKind.SERVICE)
        case "trace_id":
            args["trace_id"] = "0af7651916cd43dd8448eb211c80319c"
        case "parent":
            args["parent"] = store.begin(TxnKind.ANALYSIS, org=org, actor=svc, key="other")
        case "no_trace_id":
            args["trace_id"] = None
    with pytest.raises(ObservabilityError, match="different work") as error:
        store.begin(TxnKind.PUBLISH, org=org, key="pub-1", **args)  # type: ignore[arg-type]
    assert TRACE not in str(error.value)


# L4 (3): `transaction()` on a closed key refuses before the body runs...
@pytest.mark.parametrize("close", ["commit", "abort"])
def test_transaction_refuses_a_closed_key_before_running_the_body(
    store: Store, org: str, svc: str, close: str
) -> None:
    txn = store.begin(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1")
    if close == "commit":
        store.commit(org, txn)
    else:
        store.abort(org, txn, "broker.down")
    ran = False
    with (
        pytest.raises(ObservabilityError, match="already closed"),
        store.transaction(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1"),
    ):
        ran = True
    assert not ran


# ...and when the body fails, its own exception comes out, not the store's.
# Re-review L-3: an interrupt, an exit or a cancellation aborts too, so a retry does not resume a
# half-done transaction with partial events.
@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit, asyncio.CancelledError])
def test_an_interrupt_aborts_the_transaction_and_propagates(
    store: Store, org: str, svc: str, interrupt: type[BaseException]
) -> None:
    with (
        pytest.raises(interrupt),
        store.transaction(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1") as txn,
    ):
        store.record("publish.started", org=org, actor=svc, txn=txn)
        raise interrupt
    assert store.txn_status(org, txn) is TxnStatus.ABORTED
    reason = _raw(store).execute("SELECT reason_code FROM txn WHERE txn_uuid = ?", (txn,))
    assert reason.fetchone() == (f"exception.{interrupt.__name__.lower()}",)
    with (
        pytest.raises(ObservabilityError, match="already closed"),
        store.transaction(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1"),
    ):
        pass  # the retry does not resume it


# Re-review round 3, Info-1: a run that died mid-body (no abort: the process was killed) leaves
# its transaction open. A retry with the same key must not continue it with the dead run's
# partial events: the stale transaction is aborted as `stale.open` and the retry is refused.
def test_a_retry_after_a_crash_aborts_the_stale_open_transaction(
    store: Store, org: str, svc: str
) -> None:
    stale = store.begin(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="7")
    store.record("epoch.half", org=org, actor=svc, txn=stale, at=1)
    ran = False
    with (
        pytest.raises(ObservabilityError, match="left open by an earlier run"),
        store.transaction(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="7"),
    ):
        ran = True
    assert not ran
    assert store.txn_status(org, stale) is TxnStatus.ABORTED
    reason = _raw(store).execute("SELECT reason_code FROM txn WHERE txn_uuid = ?", (stale,))
    assert reason.fetchone() == ("stale.open",)
    with (
        pytest.raises(ObservabilityError, match="already closed"),
        store.transaction(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="7"),
    ):
        pass


def test_transaction_on_a_new_key_runs_and_begin_retry_stays_a_no_op(
    store: Store, org: str, svc: str
) -> None:
    with store.transaction(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="8") as txn:
        assert store.begin(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="8") == txn
    assert store.txn_status(org, txn) is TxnStatus.COMMITTED


def test_the_body_exception_is_not_masked_when_the_abort_fails(
    store: Store, org: str, svc: str
) -> None:
    class PublishFailedError(RuntimeError):
        pass

    with (
        pytest.raises(PublishFailedError) as error,
        store.transaction(TxnKind.PUBLISH, org=org, actor=svc, key="pub-1") as txn,
    ):
        store.commit(org, txn)  # the body closes it itself, then fails
        raise PublishFailedError
    assert any("could not be marked aborted" in note for note in error.value.__notes__)
    assert store.txn_status(org, txn) is TxnStatus.COMMITTED


# L4 (1): times and versions are exact integers in range: no bool, no float.
@pytest.mark.parametrize("at", [True, False, 5.0, -1, 2**53])
def test_event_time_is_an_integer_in_range(store: Store, org: str, svc: str, at: object) -> None:
    with pytest.raises(ObservabilityError, match="at must be"):
        store.record("service.started", org=org, actor=svc, at=at)  # type: ignore[arg-type]


@pytest.mark.parametrize("version", [True, 2.0, 0, 2**53, 2**63])
def test_state_version_is_an_integer_in_range(
    store: Store, org: str, svc: str, version: object
) -> None:
    with pytest.raises(ObservabilityError, match="version must be"):
        store.transition(
            "incident.opened",
            org=org,
            actor=svc,
            subject=INCIDENT,
            state="open",
            version=version,  # type: ignore[arg-type]
        )
    assert store.events(org) == []  # the event and the state are one atomic write


def test_the_highest_version_is_accepted(store: Store, org: str, svc: str) -> None:
    _, moved = store.transition(
        "incident.final", org=org, actor=svc, subject=INCIDENT, state="final", version=MAX_INT
    )
    assert moved


def test_a_clock_that_returns_a_non_integer_is_refused() -> None:
    with (
        Store.open(":memory:", now_ms=lambda: 1.5) as store,  # type: ignore[arg-type,return-value]
        pytest.raises(ObservabilityError, match="clock must be"),
    ):
        store.org("corp")


def test_the_schema_caps_versions_and_times(store: Store, org: str, svc: str) -> None:
    store.transition(
        "incident.opened", org=org, actor=svc, subject=INCIDENT, state="open", version=1
    )
    with pytest.raises(sqlite3.IntegrityError):
        _raw(store).execute("UPDATE state SET version = ?", (2**53,))
    with pytest.raises(sqlite3.IntegrityError):
        _raw(store).execute(
            "INSERT INTO event (event_uuid, org_uuid, actor_uuid, type, at) "
            "VALUES ('1a1a1a1a-1a1a-4a1a-8a1a-1a1a1a1a1a1a', ?, ?, 'service.started', ?)",
            (org, svc, 2**53),
        )
    with pytest.raises(sqlite3.IntegrityError):
        _raw(store).execute(
            "INSERT INTO principal VALUES ('19191919-1919-4919-8919-191919191919', 'org', NULL, "
            "'late', ?)",
            (2**53,),
        )


# L4 (4): the detail is read once, so what is checked is what is stored.
def test_detail_is_read_once(store: Store, org: str, svc: str) -> None:
    class Shifty(Mapping[str, str]):
        """Answers a safe value first, then content."""

        def __init__(self) -> None:
            self.reads = 0

        def __getitem__(self, key: str) -> str:
            self.reads += 1
            return "ok" if self.reads == 1 else "/etc/passwd"

        def __iter__(self) -> Iterator[str]:
            return iter(["outcome"])

        def __len__(self) -> int:
            return 1

    store.record("service.seen", org=org, actor=svc, detail=Shifty())
    (row,) = store.events(org)
    assert row.detail == {"outcome": "ok"}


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
        {"outcome": "x" * 129},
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
        # re-review round 3, Low-1: hashes, domains and addresses passed as codes
        _MD5,
        _SHA1,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "c2.evil.example",
        "ip_203_0_113_5",
        "abcdefabcdef",  # 12 hex letters in a row
        "x.deadbeefcafe",
        "a-b",  # codes have no hyphens
        "a..b",
        ".a",
        "a.",
        "exception.Timeout",
        f"{_MD5}--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",  # a hash as an ID prefix
    ],
)
def test_detail_holds_only_ids_counts_and_codes(
    store: Store, org: str, svc: str, value: object
) -> None:
    for key in DETAIL_KEYS:  # no key, whatever its kind, takes any of these
        with pytest.raises(ObservabilityError) as error:
            store.record("message.received", org=org, actor=svc, detail={key: value})  # type: ignore[dict-item]
        assert str(value) not in str(error.value)


# Re-review round 3, Low-1: detail keys are a closed vocabulary, each with one kind of value.


@pytest.mark.parametrize(
    "key",
    [
        "file", "host", "domain", "url", "ip", "ip_int", "t", "user", "field", "note", "path",
        "pass_word", "pwd", "credential", "cred", "auth", "bearer", "cookie", "jwt", "session",
        "sha256", "md5", "hash", "gt", "is_tp", "api_k_e_y", "v", "n",
    ],
)  # fmt: skip
def test_detail_keys_are_a_closed_vocabulary(store: Store, org: str, svc: str, key: str) -> None:
    with pytest.raises(ObservabilityError, match="detail key") as error:
        store.record("service.seen", org=org, actor=svc, detail={key: None})
    assert str(error.value) == "detail key is not in the vocabulary (DETAIL_KEYS)"  # no echo


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("records", "ok"),
        ("records", True),
        ("replayed", 1),
        ("replayed", "ok"),
        ("incident_id", "ok"),
        ("incident_id", 5),
        ("incident_id", True),
        ("outcome", 5),
        ("outcome", True),
        ("outcome", "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c"),
        ("outcome", "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c"),
    ],
)
def test_each_detail_key_takes_only_its_kind(
    store: Store, org: str, svc: str, key: str, value: object
) -> None:
    with pytest.raises(ObservabilityError, match="detail"):
        store.record("service.seen", org=org, actor=svc, detail={key: value})  # type: ignore[dict-item]


# Re-review round 3, Info-2: the writer refuses a backslash too, even if a value form let one in.
def test_the_writer_refuses_a_backslash_in_detail(
    store: Store, org: str, svc: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sentinel_obs.store._is_code", lambda value: True)  # a looser form
    with pytest.raises(ObservabilityError, match="backslash") as error:
        store.record("service.seen", org=org, actor=svc, detail={"outcome": 'a\\b"c'})
    assert "a\\b" not in str(error.value)
    assert store.events(org) == []


def test_the_vocabulary_is_codes_of_four_kinds() -> None:
    assert set(DETAIL_KEYS.values()) == set(DetailKind)
    for key in DETAIL_KEYS:
        assert key.isascii() and key.replace("_", "").isalpha() and key.islower()


def test_detail_round_trips_ids_counts_and_codes(store: Store, org: str, svc: str) -> None:
    detail: dict[str, int | bool | str | None] = {
        "incident_id": INCIDENT.id,
        "marking_id": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
        "event_id": "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
        "records": 512,
        "delta": -3,
        "bytes": 2**63 - 1,
        "dead_lettered": 0,
        "replayed": True,
        "version": None,
        "outcome": "exception.broker_down_error",
    }
    store.record("epoch.batch", org=org, actor=svc, detail=detail)
    (row,) = store.events(org)
    assert row.detail == detail


# Re-review L-2: each subject type has its own id form, so an indicator (an IP address, a hash, a
# domain) cannot pass as an id, and detail keys cannot name secrets or labels.
_ID = "0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c"
_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.mark.parametrize(
    ("subject_type", "subject_id"),
    [
        (SubjectType.EPOCH, "198.51.100.7"),  # an IP address
        (SubjectType.EPOCH, "epoch-41"),
        (SubjectType.EPOCH, "1" * 21),
        (SubjectType.SERVICE, _SHA256),  # a file hash
        (SubjectType.SERVICE, _SHA256[:16]),
        (SubjectType.SERVICE, "c2.evil-corp.example"),  # a domain
        (SubjectType.SERVICE, "41"),
        (SubjectType.SERVICE, "Sentineld"),
        (SubjectType.SERVICE, "-leading-hyphen"),
        (SubjectType.SERVICE, "a" * 65),
        (SubjectType.SERVICE, "alice@corp.example"),
        # re-review round 3, Low-2: a hex run anywhere in a service id is a hash
        (SubjectType.SERVICE, f"md5-{_MD5}"),
        (SubjectType.SERVICE, f"sha1-{_SHA1}"),
        (SubjectType.SERVICE, "gdeadbeefdeadbeefdeadbeef"),
        (SubjectType.SERVICE, "deadbeefdeadbee"),
        (SubjectType.SERVICE, "svc-a1b2c3d4e5f6"),
        (SubjectType.INCIDENT, f"x{_MD5}--{_ID}"),  # nor in a Sentinel ID prefix
        (SubjectType.MESSAGE, f"incident--{_ID}"),
        (SubjectType.MESSAGE, "41"),
        (SubjectType.INCIDENT, "c2.evil-corp.example"),
        (SubjectType.INCIDENT, "sentineld"),
        (SubjectType.INCIDENT, _ID),
        (SubjectType.INCIDENT, f"{'x' * 64}--{_ID}"),  # a Sentinel ID prefix is <= 63
        (SubjectType.CHECKPOINT, "41"),
        (SubjectType.DATASET, "/var/log/syslog"),
        (SubjectType.PUBLISH, "https://evil.example/a"),
        (SubjectType.ANALYSIS, _SHA256),
    ],
)
def test_each_subject_type_has_its_own_id_form(subject_type: SubjectType, subject_id: str) -> None:
    with pytest.raises(ObservabilityError) as error:
        Subject(subject_type, subject_id)
    assert subject_id not in str(error.value)


@pytest.mark.parametrize(
    ("subject_type", "subject_id"),
    [
        (SubjectType.EPOCH, "41"),
        (SubjectType.EPOCH, "0"),
        (SubjectType.MESSAGE, _ID),
        (SubjectType.SERVICE, "sentinel-cti"),
        (SubjectType.SERVICE, "sentineld"),
        (SubjectType.SERVICE, "deadbeef"),  # short hex-only names are still names
        (SubjectType.INCIDENT, f"incident--{_ID}"),
        (SubjectType.INCIDENT, f"{'x' * 63}--{_ID}"),  # the longest Sentinel ID prefix
        (SubjectType.CHECKPOINT, f"checkpoint--{_ID}"),
        (SubjectType.PUBLISH, f"publish--{_ID}"),
        (SubjectType.ANALYSIS, f"ana--{_ID}"),
        (SubjectType.DATASET, f"dataset--{_ID}"),
    ],
)
def test_subject_ids_the_store_accepts_the_schema_accepts(
    store: Store, org: str, svc: str, subject_type: SubjectType, subject_id: str
) -> None:
    subject = Subject(subject_type, subject_id)
    if subject_type is SubjectType.SERVICE:
        store.user(org, subject_id, kind=PrincipalKind.SERVICE)  # a service subject is registered
    store.transition("element.seen", org=org, actor=svc, subject=subject, state="up", version=1)
    assert store.state_of(org, subject) is not None


# Re-review round 3, Low-2: a service subject names a service principal of the same org, so a
# hostname or an address in service-id form (`ip-203-0-113-5`) cannot be recorded as one.
@pytest.mark.parametrize("name", ["ip-203-0-113-5", "evil-example-com", "alice", "other-svc"])
def test_a_service_subject_must_be_a_registered_service_of_the_org(
    store: Store, org: str, svc: str, name: str
) -> None:
    store.user(org, "alice")  # a user, not a service
    other = store.org("other")
    store.user(other, "other-svc", kind=PrincipalKind.SERVICE)  # a service of another org
    subject = Subject(SubjectType.SERVICE, name)
    with pytest.raises(ObservabilityError, match="registered service") as error:
        store.record("service.seen", org=org, actor=svc, subject=subject)
    assert name not in str(error.value)
    assert store.events(org) == []


@pytest.mark.parametrize(
    "detail",
    [
        {"opencti_token": "34098fce-860f-48ae-8e50-ebd3cc5e41da"},
        {"password": "hunter2"},
        {"ground_truth": "malicious"},
        {"is_attack": True},
        {"api_key": 1},
        {"seed": 42},
        {"label": "benign"},
        {"indicator_id": f"indicator--{_ID}"},
        {"ioc_count": 3},
        {"verdict": "benign"},
        {"client_secret": None},
        {"malicious": False},
    ],
)
def test_detail_keys_never_name_secrets_or_labels(
    store: Store, org: str, svc: str, detail: dict[str, int | bool | str | None]
) -> None:
    with pytest.raises(ObservabilityError, match="detail key") as error:
        store.record("service.seen", org=org, actor=svc, detail=detail)
    for key, value in detail.items():
        assert key not in str(error.value)
        assert str(value) not in str(error.value) or value is None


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
