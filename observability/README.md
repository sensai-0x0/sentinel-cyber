# Observability (`sentinel_obs`)

A lightweight SQLite store of what Sentinel's services did: the **state** of each tracked element,
the **transactions** that moved it, and the **events** along the way. One file, the Python
standard library only.

## Tables
Four, no more than the model needs. The full DDL, with every constraint, is
`src/sentinel_obs/schema.sql`.

| Table | One row per | Key | Linked by key to | Linked by field to |
|---|---|---|---|---|
| `principal` | org, user or service | `principal_uuid` | its org (`org_uuid`, null for an org) | |
| `txn` | unit of work: ingest epoch, publish, analysis, replay, dataset check | `txn_uuid` | org, actor, parent txn | `trace_id` (W3C) to bus messages and logs |
| `event` | thing that happened (append-only) | `event_uuid` | org, actor, txn | `(subject_type, subject_id)` to `state` |
| `state` | tracked element (incident, epoch, checkpoint, ...) | `(org_uuid, subject_type, subject_id)` | org, the event that set it (`last_event_uuid`) | |

## Rules the schema enforces
These hold in the schema itself (CHECKs and triggers), for any writer, not only the Python
`Store`: they hold with `foreign_keys` and `recursive_triggers` off, and `INSERT OR REPLACE`
cannot get round them.
- **STRICT tables.** Declared types are enforced; every enum, UUID, trace id, time and size has a
  CHECK. No TEXT column takes a NUL (`instr(x, char(0)) = 0`): SQLite's `length()` and `GLOB` stop
  at the first NUL, so anything could otherwise hide after one.
- **One UUID per org and per user or service.** UUIDv5 from a fixed namespace, so the same org or
  user gets the same UUID in every process. Users belong to exactly one org. A principal is
  immutable, and a name is never taken twice.
- **Keys everywhere.** Every reference is a foreign key with its own index. Triggers keep every
  reference inside one organisation.
- **Idempotent.** Transaction and event UUIDs are derived from their content. Re-inserting an
  existing principal, transaction or event, or a state at a version not above the stored one, is
  ignored (even as `INSERT OR REPLACE`, and even after the event's transaction has closed).
- **Append-only events; final transactions; monotonic state.** Events cannot be updated or
  deleted. A transaction's identity (`txn_uuid`, org, actor, parent, kind, trace id, start) never
  changes, and a committed or aborted transaction cannot change or take new events. Every update
  of a state raises its version and keeps its key, and every state names the event about that
  subject that set it.
- **Nothing is deleted.** No principal, transaction, event or state row can be deleted: with
  foreign keys off, a delete would orphan what refers to it, and a delete followed by an insert
  would undo the rules above. Retention, when it is built, needs a schema version that allows it.
- **UTC.** Times are epoch milliseconds, like OCSF `time`, from 0 to 2^53 - 1. Versions run
  from 1 to 2^53 - 1.
- **No event content.** Exactly these forms, in the `Store` and in the schema (errors never echo a
  value):

  | Field | Allowed |
  |---|---|
  | `detail` | a flat JSON object in canonical form: minified (what SQLite `json()` returns) with its keys in strictly ascending order, so no key repeats. Keys come only from a closed vocabulary, `DETAIL_KEYS` (listed below), and each key takes `null` or one kind of value: an **id** (a lowercase UUID, or a Sentinel ID), a **count** (an integer, 64-bit, at most 20 characters), a **code** (dotted lowercase words `^[a-z_]+(\.[a-z_]+)*$`, 1 to 64 characters, with no 12 hex letters in a row) or a **flag** (`true`, `false`). No floats, nesting or free text, and no backslash, so no JSON escape (every key and value reads as exactly its text). At most 4096 bytes. |
  | `subject_id` | the form of its subject type: `epoch` its number `^[0-9]{1,20}$`; `message` its lowercase UUID; `service` its name `^[a-z][a-z0-9-]{0,63}$` (no dots, never 12 hex digits in a row, which is a hash), and it must be a registered service principal of the same org (trigger `event_insert`), so an address or hostname in that form (`ip-203-0-113-5`) cannot pass; `incident`, `checkpoint`, `publish`, `analysis`, `dataset` a Sentinel ID. So an address, a hash or a domain cannot pass as an id. |
  | Sentinel ID | `<prefix>--<uuid>`: prefix `^[a-z][a-z0-9-]{0,62}$` with no 12 hex digits in a row (a type name, not a hash), then a lowercase UUID. |
  | event `type` | `<domain>.<action>`, lowercase |
  | `state`, `reason_code` | lowercase codes |
  | principal `name` | an identity, not content: `^[A-Za-z0-9_.:/@-]{1,128}$` (an org, user or service name). The transaction `key` has the same form and is only hashed into the transaction UUID. |

  The `detail` vocabulary (`DETAIL_KEYS`; schema.sql lists the same keys, so adding one is a
  schema change). The ids are those plan 0007 §6.5 logs:

  | Kind | Keys |
  |---|---|
  | id | `analysis_id`, `bundle_id`, `dataset_id`, `event_id`, `finding_id`, `incident_id`, `log_id`, `marking_id`, `message_id`, `txn_id` |
  | count | `attempt`, `bytes`, `dead_lettered`, `delta`, `duration_ms`, `epoch`, `events`, `findings`, `incidents`, `published`, `records`, `redelivered`, `retried`, `revisions`, `severity_id`, `skipped`, `version` |
  | code | `kind`, `outcome`, `reason`, `severity`, `stage`, `status` |
  | flag | `partial`, `provisional`, `replayed` |

  The forms bound what fits; they do not judge meaning. A code can still spell words
  (`ignore_previous_instructions`) or a hostname without digits (`evil.example`), and a
  UUID-shaped id could carry 128 bits of anything, such as an MD5 written as a UUID. A source
  type with a hyphen (`windows-security`) is not a code. Abort reasons are codes.

## Every writer must
The schema cannot set connection state. Every connection that writes, in any language, must set:
- `PRAGMA foreign_keys = ON`: SQLite does not enforce foreign keys without it.
- `PRAGMA trusted_schema = OFF`: so a tampered file cannot make the connection run functions or
  virtual tables from its schema. (`Store.open` also refuses a file whose schema is not exactly
  `schema.sql`.)

`Store.open` sets both, and `busy_timeout`, WAL and `synchronous = NORMAL` for a file.

## Granularity
Write per transaction, per state change and per notable event, never per pipeline record. The
hot path batches (plan 0007); this store records what each batch did.

## Use
```python
from sentinel_obs import PrincipalKind, Store, Subject, SubjectType, TxnKind, TxnStatus

with Store.open("observability/data/sentinel.sqlite3") as store:
    org = store.org("corp")
    svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
    with store.transaction(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="epoch-41") as txn:
        store.record("epoch.batch", org=org, actor=svc, txn=txn, detail={"records": 512})
    incident = Subject(SubjectType.INCIDENT, "incident--...")
    store.transition("incident.published", org=org, actor=svc, subject=incident,
                     state="published", version=2)
    assert store.txn_status(org, txn) is TxnStatus.COMMITTED  # read inside an org
```
`observability/data/` is not tracked.

- `begin` with the same org, kind and key is a no-op retry only with the same actor, trace id and
  parent; anything else raises (the key is already used by different work).
- `commit(org, txn)`, `abort(org, txn, reason_code)` and `txn_status(org, txn)` act only inside
  `org`: a transaction UUID can be derived from (org, kind, key), so another org's transaction is
  "no such transaction".
- `transaction()` runs its body only in a transaction it has just created. Before the body runs,
  it raises if that key's transaction is already closed. If it is still open (a run that died
  without aborting, or another caller using the same key now), it aborts it as `stale.open` and
  raises, so the retry does not continue the dead run's partial events. Retry such work under a
  new key. If the body raises anything, including `KeyboardInterrupt`, `SystemExit` or `CancelledError`, the
  transaction is aborted (`exception.<type>`) and that exception propagates, even when the abort
  cannot be recorded (a note is added). A retry never resumes half-done work.
- `at`, versions and the clock's value must be exact `int`s (not `bool`, not `float`). Times are
  0 to `MAX_INT` (2^53 - 1); versions are 1 to `MAX_INT`. A state at `MAX_INT` can never move
  again, so a subject's owner counts its versions up from 1.

## Opening a file
`Store.open` refuses, rather than repairs, anything it cannot trust (POSIX only):
- Missing directories are created 0700, each one. The store's directory must be owned by this
  user and not writable by group or others.
- The file is opened without following a symbolic link (`O_NOFOLLOW`), must be a regular file
  owned by this user with no other hard link, and is narrowed to 0600 if it is wider. So are its
  `-wal` and `-shm` files, before and after SQLite opens them. SQLite must have opened the same
  file (device and inode) that was checked.
- The schema is created, or checked, under one write lock (`BEGIN IMMEDIATE`) that re-reads
  `PRAGMA user_version`, so two processes opening the same new file do not race.
- `sqlite_schema` must equal `schema.sql` exactly (SQL compared with whitespace normalised). Only
  `sqlite_stat1` and `sqlite_stat4`, with exactly the SQL `ANALYZE` creates them with, are
  ignored. Any other object is compared, whatever its name, `sqlite_stat2` and `sqlite_stat3`
  (which current SQLite never writes) included. A forged, stale or foreign file, or an unknown version, is
  refused.
- An existing file must pass `PRAGMA quick_check`, which re-checks every row against the CHECK,
  NOT NULL and type rules; a file that fails is refused. **Rules that only triggers enforce are
  not re-checked on open**: immutability, final transactions, rising versions, organisation
  boundaries, registered service subjects and the members of `detail`. A writer that drops a
  trigger, writes, and recreates it can leave rows that break them.
  - It fails closed: **one row that breaks a CHECK makes the whole store refuse to open**, for
    reading and writing, until the file is moved aside. A writer that turns on
    `ignore_check_constraints` can therefore make the store unavailable, never make it serve
    the bad row.
  - It does not check UNIQUE constraints or that each index matches its table
    (`PRAGMA integrity_check` does, at a higher cost).
  - It reads the whole file: its cost is O(file size) on every open.
- `events()` re-checks every row with the writer's own code (event type, time range, and `detail`
  must be exactly the text `record` would have written), so a row that breaks a trigger-only rule
  is never returned. It skips such a row, or any it cannot read, instead of failing the whole read, logs the number skipped (never a value), and adds it to
  `Store.unreadable_events`.

## Status
Built: the schema (version 4) and the Python writer and reader, with tests. Not built: a Rust
writer for `sentineld`, wiring into the services, retention, and dashboards. Changing the schema
needs a new `PRAGMA user_version` and a migration; the store refuses to open a version it does
not know. Versions 1 to 3 were never released and have no migration (their rows might not meet
version 4): such a file is refused, to be moved aside.
