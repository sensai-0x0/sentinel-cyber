-- Sentinel observability store, schema version 1 (PRAGMA user_version = 1).
--
-- Four tables, no more than the model needs:
--   principal  who: one UUID per organisation and per user or service, a user belongs to an org
--   txn        a unit of work (an ingest epoch, a publish, an analysis run), with its outcome
--   event      what happened: append-only, optionally inside a transaction, about a subject
--   state      where each tracked element is now: one row per (org, subject), versioned
--
-- Keys link the tables (every reference is a FOREIGN KEY, enforced with PRAGMA foreign_keys=ON).
-- Records are also linked by fields that are not keys: the W3C trace id joins a transaction to the
-- bus messages and logs of the same work, and (subject_type, subject_id) joins an event to the
-- state of the thing it is about.
--
-- Strict by construction: STRICT tables (declared types are enforced), CHECK constraints on every
-- enum, UUID, time and size, an explicit index for every foreign key and query path, and unique
-- keys for idempotency (re-delivery of the same event is a no-op, AGENTS.md invariant 6).
-- All times are UTC epoch milliseconds, like OCSF `time`.
--
-- Nothing here holds event content. `detail` carries IDs, counts and codes only; the writer
-- refuses anything else (AGENTS.md invariant 7, security.md).

-- A canonical lowercase UUID: 8-4-4-4-12 hexadecimal digits.
-- (SQLite has no regex by default; GLOB with character classes is exact.)

CREATE TABLE principal (
    principal_uuid TEXT    NOT NULL PRIMARY KEY
        CHECK (length(principal_uuid) = 36 AND principal_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    kind           TEXT    NOT NULL CHECK (kind IN ('org', 'user', 'service')),
    -- An org has no org; a user or service belongs to exactly one org.
    org_uuid       TEXT    REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    name           TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    created_at     INTEGER NOT NULL CHECK (created_at >= 0),
    CHECK ((kind = 'org') = (org_uuid IS NULL)),
    UNIQUE (kind, org_uuid, name)
) STRICT;

CREATE INDEX principal_by_org ON principal (org_uuid) WHERE org_uuid IS NOT NULL;
-- UNIQUE treats NULLs as distinct, so org names need their own unique index.
CREATE UNIQUE INDEX principal_org_name ON principal (name) WHERE kind = 'org';

CREATE TABLE txn (
    txn_uuid        TEXT    NOT NULL PRIMARY KEY
        CHECK (length(txn_uuid) = 36 AND txn_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    org_uuid        TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    actor_uuid      TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    parent_txn_uuid TEXT    REFERENCES txn (txn_uuid) ON DELETE RESTRICT,
    kind            TEXT    NOT NULL CHECK (kind IN (
                        'ingest_epoch', 'publish', 'analysis', 'replay', 'dataset_check')),
    status          TEXT    NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'committed', 'aborted')),
    -- W3C Trace Context trace-id (32 lowercase hex, not all zero): links to bus messages and logs.
    trace_id        TEXT    CHECK (trace_id IS NULL OR (length(trace_id) = 32
                        AND NOT trace_id GLOB '*[^0-9a-f]*'
                        AND trace_id <> '00000000000000000000000000000000')),
    -- Why an aborted transaction failed: a code, never free text.
    reason_code     TEXT    CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
                        AND NOT reason_code GLOB '*[^a-z0-9_.-]*')),
    started_at      INTEGER NOT NULL CHECK (started_at >= 0),
    ended_at        INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
    CHECK ((status = 'open') = (ended_at IS NULL)),
    CHECK ((status = 'aborted') = (reason_code IS NOT NULL)),
    CHECK (parent_txn_uuid IS NULL OR parent_txn_uuid <> txn_uuid)
) STRICT;

CREATE INDEX txn_by_org_time   ON txn (org_uuid, started_at);
CREATE INDEX txn_by_actor      ON txn (actor_uuid, started_at);
CREATE INDEX txn_by_parent     ON txn (parent_txn_uuid) WHERE parent_txn_uuid IS NOT NULL;
CREATE INDEX txn_by_trace      ON txn (trace_id) WHERE trace_id IS NOT NULL;
CREATE INDEX txn_open          ON txn (kind, started_at) WHERE status = 'open';

CREATE TABLE event (
    event_uuid   TEXT    NOT NULL PRIMARY KEY
        CHECK (length(event_uuid) = 36 AND event_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    org_uuid     TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    actor_uuid   TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    txn_uuid     TEXT    REFERENCES txn (txn_uuid) ON DELETE RESTRICT,
    -- `<domain>.<action>`, lowercase, e.g. `epoch.committed`, `incident.published`.
    type         TEXT    NOT NULL CHECK (length(type) BETWEEN 3 AND 64
                     AND type GLOB '[a-z]*.[a-z]*' AND NOT type GLOB '*[^a-z0-9_.]*'),
    -- The tracked element this event is about; joins to `state` by field, not by key, because
    -- an event may come before the element has a state.
    subject_type TEXT    CHECK (subject_type IS NULL OR subject_type IN (
                     'incident', 'epoch', 'checkpoint', 'message', 'publish', 'analysis',
                     'dataset', 'service')),
    subject_id   TEXT    CHECK (subject_id IS NULL OR (length(subject_id) BETWEEN 1 AND 128
                     AND NOT subject_id GLOB '*[^A-Za-z0-9_.:/@-]*')),
    at           INTEGER NOT NULL CHECK (at >= 0),
    -- IDs, counts and codes only (a flat JSON object). Never event content.
    detail       TEXT    NOT NULL DEFAULT '{}'
                     CHECK (json_valid(detail) AND json_type(detail) = 'object'
                     AND length(detail) <= 4096),
    CHECK ((subject_type IS NULL) = (subject_id IS NULL))
) STRICT;

CREATE INDEX event_by_org_time ON event (org_uuid, at);
CREATE INDEX event_by_actor    ON event (actor_uuid, at);
CREATE INDEX event_by_txn      ON event (txn_uuid, at) WHERE txn_uuid IS NOT NULL;
CREATE INDEX event_by_subject  ON event (org_uuid, subject_type, subject_id, at)
    WHERE subject_type IS NOT NULL;
CREATE INDEX event_by_type     ON event (type, at);

CREATE TABLE state (
    org_uuid        TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT,
    subject_type    TEXT    NOT NULL CHECK (subject_type IN (
                        'incident', 'epoch', 'checkpoint', 'message', 'publish', 'analysis',
                        'dataset', 'service')),
    subject_id      TEXT    NOT NULL CHECK (length(subject_id) BETWEEN 1 AND 128
                        AND NOT subject_id GLOB '*[^A-Za-z0-9_.:/@-]*'),
    -- The element's current state, a lowercase code such as `provisional`, `published`.
    state           TEXT    NOT NULL CHECK (length(state) BETWEEN 1 AND 32
                        AND NOT state GLOB '*[^a-z0-9_]*'),
    -- Monotonic: a write with a version not above the stored one is ignored by the writer.
    version         INTEGER NOT NULL CHECK (version >= 1),
    -- The event that moved it here: a key, so every state is explained by a recorded event.
    last_event_uuid TEXT    NOT NULL REFERENCES event (event_uuid) ON DELETE RESTRICT,
    updated_at      INTEGER NOT NULL CHECK (updated_at >= 0),
    PRIMARY KEY (org_uuid, subject_type, subject_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX state_by_state      ON state (org_uuid, subject_type, state);
CREATE INDEX state_by_last_event ON state (last_event_uuid);

-- The event is append-only: no updates, no deletes.
CREATE TRIGGER event_append_only_update BEFORE UPDATE ON event
BEGIN SELECT RAISE(ABORT, 'event is append-only'); END;
CREATE TRIGGER event_append_only_delete BEFORE DELETE ON event
BEGIN SELECT RAISE(ABORT, 'event is append-only'); END;

-- A state's version only goes up.
CREATE TRIGGER state_version_monotonic BEFORE UPDATE OF version ON state
WHEN NEW.version <= OLD.version
BEGIN SELECT RAISE(ABORT, 'state version must increase'); END;

-- A closed transaction stays closed.
CREATE TRIGGER txn_closed_is_final BEFORE UPDATE ON txn
WHEN OLD.status <> 'open'
BEGIN SELECT RAISE(ABORT, 'transaction is already closed'); END;

-- Every reference stays inside one organisation.
CREATE TRIGGER principal_org_is_org BEFORE INSERT ON principal
WHEN NEW.org_uuid IS NOT NULL
    AND (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org'
BEGIN SELECT RAISE(ABORT, 'org_uuid must name an org'); END;

CREATE TRIGGER txn_same_org BEFORE INSERT ON txn
WHEN (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org'
    OR (SELECT org_uuid FROM principal WHERE principal_uuid = NEW.actor_uuid)
        IS NOT NEW.org_uuid
    OR (NEW.parent_txn_uuid IS NOT NULL
        AND (SELECT org_uuid FROM txn WHERE txn_uuid = NEW.parent_txn_uuid) IS NOT NEW.org_uuid)
BEGIN SELECT RAISE(ABORT, 'transaction crosses organisations'); END;

CREATE TRIGGER event_same_org BEFORE INSERT ON event
WHEN (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org'
    OR (SELECT org_uuid FROM principal WHERE principal_uuid = NEW.actor_uuid)
        IS NOT NEW.org_uuid
    OR (NEW.txn_uuid IS NOT NULL
        AND (SELECT org_uuid FROM txn WHERE txn_uuid = NEW.txn_uuid) IS NOT NEW.org_uuid)
BEGIN SELECT RAISE(ABORT, 'event crosses organisations'); END;

-- Events join a transaction only while it is open.
CREATE TRIGGER event_txn_open BEFORE INSERT ON event
WHEN NEW.txn_uuid IS NOT NULL
    AND (SELECT status FROM txn WHERE txn_uuid = NEW.txn_uuid) IS NOT 'open'
BEGIN SELECT RAISE(ABORT, 'transaction is not open'); END;

-- A state is explained by an event of the same organisation about the same subject.
CREATE TRIGGER state_explained BEFORE INSERT ON state
WHEN NOT EXISTS (SELECT 1 FROM event WHERE event_uuid = NEW.last_event_uuid
    AND org_uuid = NEW.org_uuid AND subject_type = NEW.subject_type
    AND subject_id = NEW.subject_id)
BEGIN SELECT RAISE(ABORT, 'state must be explained by an event about the same subject'); END;

CREATE TRIGGER state_explained_update BEFORE UPDATE ON state
WHEN NOT EXISTS (SELECT 1 FROM event WHERE event_uuid = NEW.last_event_uuid
    AND org_uuid = NEW.org_uuid AND subject_type = NEW.subject_type
    AND subject_id = NEW.subject_id)
BEGIN SELECT RAISE(ABORT, 'state must be explained by an event about the same subject'); END;

PRAGMA user_version = 1;
