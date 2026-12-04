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
- **STRICT tables.** Declared types are enforced; every enum, UUID, trace id, time and size has a CHECK.
- **One UUID per org and per user or service.** UUIDv5 from a fixed namespace, so the same org or
  user gets the same UUID in every process. Users belong to exactly one org.
- **Keys everywhere.** Every reference is a foreign key (`PRAGMA foreign_keys = ON`) with its own
  index. Triggers keep every reference inside one organisation.
- **Idempotent.** Transaction and event UUIDs are derived from their content; a re-delivered write
  is a no-op.
- **Append-only events; final transactions; monotonic state.** Events cannot be updated or
  deleted. A committed or aborted transaction cannot change or take new events. A state's version
  only goes up, and every state names the event about that subject that set it.
- **UTC.** Times are epoch milliseconds, like OCSF `time`.
- **No event content.** `detail` is a flat object of IDs, counts and codes; anything else is
  refused, and errors never echo a value. Abort reasons are codes.

## Granularity
Write per transaction, per state change and per notable event, never per pipeline record. The
hot path batches (plan 0007); this store records what each batch did.

## Use
```python
from sentinel_obs import Store, Subject, SubjectType, TxnKind, PrincipalKind

with Store.open("observability/data/sentinel.sqlite3") as store:
    org = store.org("corp")
    svc = store.user(org, "sentineld", kind=PrincipalKind.SERVICE)
    with store.transaction(TxnKind.INGEST_EPOCH, org=org, actor=svc, key="epoch-41") as txn:
        store.record("epoch.batch", org=org, actor=svc, txn=txn, detail={"records": 512})
    incident = Subject(SubjectType.INCIDENT, "incident--...")
    store.transition("incident.published", org=org, actor=svc, subject=incident,
                     state="published", version=2)
```
`observability/data/` is not tracked.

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
- `sqlite_schema` must equal `schema.sql` exactly (SQL compared with whitespace normalised;
  `sqlite_stat*` tables from `ANALYZE` are ignored). A forged, stale or foreign file, or an
  unknown version, is refused.

## Status
Built: the schema (version 1) and the Python writer and reader, with tests. Not built: a Rust
writer for `sentineld`, wiring into the services, retention, and dashboards. Changing the schema
needs a new `PRAGMA user_version` and a migration; the store refuses to open a version it does
not know.
