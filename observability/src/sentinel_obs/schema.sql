-- Sentinel observability store, schema version 4 (PRAGMA user_version = 4).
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
-- The schema enforces its rules by itself, for every writer, not only the Python Store: STRICT
-- tables, a CHECK on every column, and triggers that keep principals and transaction identity
-- immutable, events append-only, closed transactions final, state versions rising, and every
-- reference inside one organisation. The triggers hold with foreign_keys OFF and
-- recursive_triggers OFF, and they make INSERT OR REPLACE harmless: re-inserting an existing
-- principal, transaction or event, or a state at a version that is not higher, is ignored
-- (idempotent re-delivery, AGENTS.md invariant 6) instead of deleting and rewriting the row.
-- Every writer must still set PRAGMA foreign_keys = ON and PRAGMA trusted_schema = OFF.
--
-- Every TEXT CHECK refuses NUL (instr(x, char(0)) = 0): SQLite's length() and GLOB stop at the
-- first NUL, so without it anything could hide after one. All times are UTC epoch milliseconds,
-- like OCSF `time`. Times and state versions are at most 9007199254740991 (2^53 - 1): exact in
-- JSON and JavaScript, far below SQLite's limit. A state at that version can never move again.
--
-- Nothing here holds event content. `detail` carries IDs, counts, codes and flags under a closed
-- vocabulary of keys; anything else is refused (AGENTS.md invariant 7, security.md).

-- A canonical lowercase UUID: 8-4-4-4-12 hexadecimal digits, and no NUL.
-- (SQLite has no regex by default; GLOB with character classes is exact up to a NUL.)

CREATE TABLE principal (
    principal_uuid TEXT    NOT NULL PRIMARY KEY
        CHECK (length(principal_uuid) = 36 AND instr(principal_uuid, char(0)) = 0
            AND principal_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    kind           TEXT    NOT NULL CHECK (instr(kind, char(0)) = 0
                       AND kind IN ('org', 'user', 'service')),
    -- An org has no org; a user or service belongs to exactly one org.
    org_uuid       TEXT    REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                       CHECK (org_uuid IS NULL OR instr(org_uuid, char(0)) = 0),
    -- An identity (an org, user or service name), not content: a short token, no spaces.
    name           TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 128
                       AND instr(name, char(0)) = 0 AND NOT name GLOB '*[^A-Za-z0-9_.:/@-]*'),
    created_at     INTEGER NOT NULL CHECK (created_at BETWEEN 0 AND 9007199254740991),
    CHECK ((kind = 'org') = (org_uuid IS NULL)),
    UNIQUE (kind, org_uuid, name)
) STRICT;

CREATE INDEX principal_by_org ON principal (org_uuid) WHERE org_uuid IS NOT NULL;
-- UNIQUE treats NULLs as distinct, so org names need their own unique index.
CREATE UNIQUE INDEX principal_org_name ON principal (name) WHERE kind = 'org';

CREATE TABLE txn (
    txn_uuid        TEXT    NOT NULL PRIMARY KEY
        CHECK (length(txn_uuid) = 36 AND instr(txn_uuid, char(0)) = 0 AND txn_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    org_uuid        TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                        CHECK (instr(org_uuid, char(0)) = 0),
    actor_uuid      TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                        CHECK (instr(actor_uuid, char(0)) = 0),
    parent_txn_uuid TEXT    REFERENCES txn (txn_uuid) ON DELETE RESTRICT
                        CHECK (parent_txn_uuid IS NULL OR instr(parent_txn_uuid, char(0)) = 0),
    kind            TEXT    NOT NULL CHECK (instr(kind, char(0)) = 0 AND kind IN (
                        'ingest_epoch', 'publish', 'analysis', 'replay', 'dataset_check')),
    status          TEXT    NOT NULL DEFAULT 'open'
                        CHECK (instr(status, char(0)) = 0
                            AND status IN ('open', 'committed', 'aborted')),
    -- W3C Trace Context trace-id (32 lowercase hex, not all zero): links to bus messages and logs.
    trace_id        TEXT    CHECK (trace_id IS NULL OR (length(trace_id) = 32
                        AND instr(trace_id, char(0)) = 0
                        AND NOT trace_id GLOB '*[^0-9a-f]*'
                        AND trace_id <> '00000000000000000000000000000000')),
    -- Why an aborted transaction failed: a code, never free text.
    reason_code     TEXT    CHECK (reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64
                        AND instr(reason_code, char(0)) = 0
                        AND NOT reason_code GLOB '*[^a-z0-9_.-]*')),
    started_at      INTEGER NOT NULL CHECK (started_at BETWEEN 0 AND 9007199254740991),
    ended_at        INTEGER CHECK (ended_at IS NULL
                        OR ended_at BETWEEN started_at AND 9007199254740991),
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
        CHECK (length(event_uuid) = 36 AND instr(event_uuid, char(0)) = 0 AND event_uuid GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
    org_uuid     TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                     CHECK (instr(org_uuid, char(0)) = 0),
    actor_uuid   TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                     CHECK (instr(actor_uuid, char(0)) = 0),
    txn_uuid     TEXT    REFERENCES txn (txn_uuid) ON DELETE RESTRICT
                     CHECK (txn_uuid IS NULL OR instr(txn_uuid, char(0)) = 0),
    -- `<domain>.<action>`, lowercase, e.g. `epoch.committed`, `incident.published`.
    type         TEXT    NOT NULL CHECK (length(type) BETWEEN 3 AND 64
                     AND instr(type, char(0)) = 0
                     AND type GLOB '[a-z]*.[a-z]*' AND NOT type GLOB '*[^a-z0-9_.]*'),
    -- The tracked element this event is about; joins to `state` by field, not by key, because
    -- an event may come before the element has a state.
    subject_type TEXT    CHECK (subject_type IS NULL OR (instr(subject_type, char(0)) = 0
                     AND subject_type IN ('incident', 'epoch', 'checkpoint', 'message',
                         'publish', 'analysis', 'dataset', 'service'))),
    -- In the form of its subject type (table CHECK below); never content.
    subject_id   TEXT    CHECK (subject_id IS NULL OR instr(subject_id, char(0)) = 0),
    at           INTEGER NOT NULL CHECK (at BETWEEN 0 AND 9007199254740991),
    -- Known keys with ids, counts, codes or flags (a flat JSON object; members checked by
    -- `event_insert`). No backslash, so no JSON escape: every key and value reads as
    -- exactly its text (an escaped key would match the vocabulary only once decoded).
    detail       TEXT    NOT NULL DEFAULT '{}'
                     CHECK (instr(detail, char(0)) = 0 AND instr(detail, '\') = 0
                     AND json_valid(detail)
                     AND json_type(detail) = 'object' AND length(detail) <= 4096),
    CHECK ((subject_type IS NULL) = (subject_id IS NULL)),
    CHECK (subject_type IS NULL OR CASE subject_type
        -- an epoch: its number
        WHEN 'epoch' THEN length(subject_id) BETWEEN 1 AND 20
            AND NOT subject_id GLOB '*[^0-9]*'
        -- a message: its UUID
        WHEN 'message' THEN length(subject_id) = 36 AND subject_id GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        -- a service: its name, no dots, and no hash (never 12 hex digits in a row); the
        -- service must also be registered (trigger `event_insert`)
        WHEN 'service' THEN length(subject_id) BETWEEN 1 AND 64
            AND subject_id GLOB '[a-z]*' AND NOT subject_id GLOB '*[^a-z0-9-]*'
            AND NOT subject_id GLOB
            '*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'
        -- everything else: a Sentinel ID, <prefix>--<uuid>, the prefix up to 63 characters
        -- and never 12 hex digits in a row (a hash is not a type name)
        ELSE length(subject_id) BETWEEN 39 AND 101 AND subject_id GLOB '[a-z]*'
            AND NOT substr(subject_id, 1, length(subject_id) - 38) GLOB '*[^a-z0-9-]*'
            AND NOT substr(subject_id, 1, length(subject_id) - 38) GLOB
            '*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'
            AND substr(subject_id, -38) GLOB
            '--[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
    END)
) STRICT;

CREATE INDEX event_by_org_time ON event (org_uuid, at);
CREATE INDEX event_by_actor    ON event (actor_uuid, at);
CREATE INDEX event_by_txn      ON event (txn_uuid, at) WHERE txn_uuid IS NOT NULL;
CREATE INDEX event_by_subject  ON event (org_uuid, subject_type, subject_id, at)
    WHERE subject_type IS NOT NULL;
CREATE INDEX event_by_type     ON event (type, at);

CREATE TABLE state (
    org_uuid        TEXT    NOT NULL REFERENCES principal (principal_uuid) ON DELETE RESTRICT
                        CHECK (instr(org_uuid, char(0)) = 0),
    subject_type    TEXT    NOT NULL CHECK (instr(subject_type, char(0)) = 0
                        AND subject_type IN ('incident', 'epoch', 'checkpoint', 'message',
                            'publish', 'analysis', 'dataset', 'service')),
    -- In the form of its subject type (table CHECK below); never content.
    subject_id      TEXT    NOT NULL CHECK (instr(subject_id, char(0)) = 0),
    -- The element's current state, a lowercase code such as `provisional`, `published`.
    state           TEXT    NOT NULL CHECK (length(state) BETWEEN 1 AND 32
                        AND instr(state, char(0)) = 0 AND NOT state GLOB '*[^a-z0-9_]*'),
    -- Monotonic: every update must raise it (trigger `state_update`).
    version         INTEGER NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    -- The event that moved it here: a key, so every state is explained by a recorded event.
    last_event_uuid TEXT    NOT NULL REFERENCES event (event_uuid) ON DELETE RESTRICT
                        CHECK (instr(last_event_uuid, char(0)) = 0),
    updated_at      INTEGER NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY (org_uuid, subject_type, subject_id),
    CHECK (subject_type IS NULL OR CASE subject_type
        -- an epoch: its number
        WHEN 'epoch' THEN length(subject_id) BETWEEN 1 AND 20
            AND NOT subject_id GLOB '*[^0-9]*'
        -- a message: its UUID
        WHEN 'message' THEN length(subject_id) = 36 AND subject_id GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        -- a service: its name, no dots, and no hash (never 12 hex digits in a row); the
        -- service must also be registered (trigger `event_insert`)
        WHEN 'service' THEN length(subject_id) BETWEEN 1 AND 64
            AND subject_id GLOB '[a-z]*' AND NOT subject_id GLOB '*[^a-z0-9-]*'
            AND NOT subject_id GLOB
            '*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'
        -- everything else: a Sentinel ID, <prefix>--<uuid>, the prefix up to 63 characters
        -- and never 12 hex digits in a row (a hash is not a type name)
        ELSE length(subject_id) BETWEEN 39 AND 101 AND subject_id GLOB '[a-z]*'
            AND NOT substr(subject_id, 1, length(subject_id) - 38) GLOB '*[^a-z0-9-]*'
            AND NOT substr(subject_id, 1, length(subject_id) - 38) GLOB
            '*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'
            AND substr(subject_id, -38) GLOB
            '--[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
    END)
) STRICT, WITHOUT ROWID;

CREATE INDEX state_by_state      ON state (org_uuid, subject_type, state);
CREATE INDEX state_by_last_event ON state (last_event_uuid);

-- Triggers. A trigger body runs its statements in order and RAISE(IGNORE) ends it, so the first
-- statement of each insert trigger makes a re-delivered row a no-op before any other check runs.
-- No row in these tables is ever deleted: with foreign_keys OFF a delete would orphan what refers
-- to it, and a delete followed by an insert would undo every rule below.

-- Principals: immutable, never deleted; a re-delivered principal is ignored; a name is not taken
-- twice (REPLACE would otherwise delete the holder).
CREATE TRIGGER principal_insert BEFORE INSERT ON principal
BEGIN
    SELECT RAISE(IGNORE)
    WHERE EXISTS (SELECT 1 FROM principal WHERE principal_uuid = NEW.principal_uuid);
    SELECT RAISE(ABORT, 'principal name is already taken')
    WHERE EXISTS (SELECT 1 FROM principal WHERE kind = NEW.kind
        AND org_uuid IS NEW.org_uuid AND name = NEW.name);
    SELECT RAISE(ABORT, 'org_uuid must name an org')
    WHERE NEW.org_uuid IS NOT NULL
        AND (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org';
END;

CREATE TRIGGER principal_immutable BEFORE UPDATE ON principal
BEGIN SELECT RAISE(ABORT, 'principal is immutable'); END;
CREATE TRIGGER principal_no_delete BEFORE DELETE ON principal
BEGIN SELECT RAISE(ABORT, 'principal is never deleted'); END;

-- Transactions: a re-delivered begin is ignored; the identity never changes; a closed transaction
-- stays closed; never deleted. Every reference stays inside one organisation.
CREATE TRIGGER txn_insert BEFORE INSERT ON txn
BEGIN
    SELECT RAISE(IGNORE) WHERE EXISTS (SELECT 1 FROM txn WHERE txn_uuid = NEW.txn_uuid);
    SELECT RAISE(ABORT, 'transaction crosses organisations')
    WHERE (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org'
        OR (SELECT org_uuid FROM principal WHERE principal_uuid = NEW.actor_uuid)
            IS NOT NEW.org_uuid
        OR (NEW.parent_txn_uuid IS NOT NULL
            AND (SELECT org_uuid FROM txn WHERE txn_uuid = NEW.parent_txn_uuid)
                IS NOT NEW.org_uuid);
END;

CREATE TRIGGER txn_update BEFORE UPDATE ON txn
BEGIN
    SELECT RAISE(ABORT, 'transaction is already closed') WHERE OLD.status <> 'open';
    SELECT RAISE(ABORT, 'transaction identity is immutable')
    WHERE NEW.txn_uuid IS NOT OLD.txn_uuid OR NEW.org_uuid IS NOT OLD.org_uuid
        OR NEW.actor_uuid IS NOT OLD.actor_uuid
        OR NEW.parent_txn_uuid IS NOT OLD.parent_txn_uuid
        OR NEW.kind IS NOT OLD.kind OR NEW.trace_id IS NOT OLD.trace_id
        OR NEW.started_at IS NOT OLD.started_at;
END;

CREATE TRIGGER txn_no_delete BEFORE DELETE ON txn
BEGIN SELECT RAISE(ABORT, 'transaction is never deleted'); END;

-- Events: append-only; a re-delivered event is ignored, even after its transaction closed; a new
-- event joins a transaction only while it is open, inside one organisation.
CREATE TRIGGER event_insert BEFORE INSERT ON event
BEGIN
    SELECT RAISE(IGNORE) WHERE EXISTS (SELECT 1 FROM event WHERE event_uuid = NEW.event_uuid);
    -- detail: every key is in the closed vocabulary (DETAIL_KEYS in store.py) and its value is
    -- null or of the key's kind: an id (a lowercase UUID or a Sentinel ID), a count (a 64-bit
    -- integer, at most 20 characters: json_each calls a bigger one an integer too, with a REAL
    -- atom), a code (dotted lowercase words: no digits, no hyphens, never 12 hex letters in a row)
    -- or a flag. (CHECK cannot read JSON members; the CASE keeps json_each off text the CHECK on
    -- `detail` will refuse anyway.)
    SELECT RAISE(ABORT, 'detail must hold only known keys with ids, counts, codes or flags')
    WHERE CASE WHEN instr(NEW.detail, char(0)) = 0 AND json_valid(NEW.detail)
            AND json_type(NEW.detail) = 'object'
        THEN EXISTS (SELECT 1 FROM json_each(NEW.detail) AS member WHERE NOT (
            member.key IN ('analysis_id', 'bundle_id', 'dataset_id', 'event_id', 'finding_id',
                'incident_id', 'log_id', 'marking_id', 'message_id', 'txn_id')
                AND (member.type = 'null' OR (member.type = 'text'
                    AND instr(member.value, char(0)) = 0 AND (
                    (length(member.value) = 36 AND member.value GLOB
                        '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]')
                    OR (length(member.value) BETWEEN 39 AND 101 AND member.value GLOB '[a-z]*'
                    AND NOT substr(member.value, 1, length(member.value) - 38)
                        GLOB '*[^a-z0-9-]*'
                    AND NOT substr(member.value, 1, length(member.value) - 38) GLOB
                        '*[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*'
                    AND substr(member.value, -38) GLOB
                    '--[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'))))
            OR member.key IN ('attempt', 'bytes', 'dead_lettered', 'delta', 'duration_ms',
                'epoch', 'events', 'findings', 'incidents', 'published', 'records',
                'redelivered', 'retried', 'revisions', 'severity_id', 'skipped', 'version')
                AND (member.type = 'null' OR (member.type = 'integer'
                    AND typeof(member.atom) = 'integer' AND length(member.atom) <= 20))
            OR member.key IN ('kind', 'outcome', 'reason', 'severity', 'stage', 'status')
                AND (member.type = 'null' OR (member.type = 'text'
                    AND instr(member.value, char(0)) = 0
                    AND length(member.value) BETWEEN 1 AND 64
                    AND NOT member.value GLOB '*[^a-z_.]*' AND NOT member.value GLOB '.*'
                    AND NOT member.value GLOB '*.' AND NOT member.value GLOB '*..*'
                    AND NOT member.value GLOB '*[a-f][a-f][a-f][a-f][a-f][a-f][a-f][a-f][a-f][a-f][a-f][a-f]*'))
            OR member.key IN ('partial', 'provisional', 'replayed')
                AND member.type IN ('true', 'false', 'null')))
        ELSE 0 END;
    -- detail is canonical: minified (what json() returns: no padding) with its keys in strictly
    -- ascending order, as the Store writes it, so no key repeats (json() keeps repeats) and one
    -- detail has one text.
    SELECT RAISE(ABORT, 'detail must be canonical JSON with its keys in order')
    WHERE CASE WHEN instr(NEW.detail, char(0)) = 0 AND json_valid(NEW.detail)
            AND json_type(NEW.detail) = 'object'
        THEN NEW.detail IS NOT json(NEW.detail)
            OR EXISTS (SELECT 1 FROM (SELECT key, lag(key) OVER (ORDER BY id) AS previous
                FROM json_each(NEW.detail)) WHERE key <= previous)
        ELSE 0 END;
    SELECT RAISE(ABORT, 'event crosses organisations')
    WHERE (SELECT kind FROM principal WHERE principal_uuid = NEW.org_uuid) IS NOT 'org'
        OR (SELECT org_uuid FROM principal WHERE principal_uuid = NEW.actor_uuid)
            IS NOT NEW.org_uuid
        OR (NEW.txn_uuid IS NOT NULL
            AND (SELECT org_uuid FROM txn WHERE txn_uuid = NEW.txn_uuid) IS NOT NEW.org_uuid);
    -- a service subject names a service principal of the same organisation, so an address or a
    -- hostname in service-id form (`ip-203-0-113-5`) cannot be recorded as one
    SELECT RAISE(ABORT, 'a service subject must be a registered service of the organisation')
    WHERE NEW.subject_type = 'service' AND NOT EXISTS (SELECT 1 FROM principal
        WHERE kind = 'service' AND org_uuid = NEW.org_uuid AND name = NEW.subject_id);
    SELECT RAISE(ABORT, 'transaction is not open')
    WHERE NEW.txn_uuid IS NOT NULL
        AND (SELECT status FROM txn WHERE txn_uuid = NEW.txn_uuid) IS NOT 'open';
END;

CREATE TRIGGER event_append_only_update BEFORE UPDATE ON event
BEGIN SELECT RAISE(ABORT, 'event is append-only'); END;
CREATE TRIGGER event_append_only_delete BEFORE DELETE ON event
BEGIN SELECT RAISE(ABORT, 'event is append-only'); END;

-- State: a write at a version not above the stored one is ignored (out-of-order and re-delivered
-- writes are safe, and REPLACE cannot roll a state back); every update raises the version and
-- keeps the key; every state is explained by an event of the same organisation about the same
-- subject; never deleted.
CREATE TRIGGER state_insert BEFORE INSERT ON state
BEGIN
    SELECT RAISE(IGNORE)
    WHERE EXISTS (SELECT 1 FROM state WHERE org_uuid = NEW.org_uuid
        AND subject_type = NEW.subject_type AND subject_id = NEW.subject_id
        AND version >= NEW.version);
    SELECT RAISE(ABORT, 'state must be explained by an event about the same subject')
    WHERE NOT EXISTS (SELECT 1 FROM event WHERE event_uuid = NEW.last_event_uuid
        AND org_uuid = NEW.org_uuid AND subject_type = NEW.subject_type
        AND subject_id = NEW.subject_id);
END;

CREATE TRIGGER state_update BEFORE UPDATE ON state
BEGIN
    SELECT RAISE(ABORT, 'state key is immutable')
    WHERE NEW.org_uuid IS NOT OLD.org_uuid OR NEW.subject_type IS NOT OLD.subject_type
        OR NEW.subject_id IS NOT OLD.subject_id;
    SELECT RAISE(ABORT, 'state version must increase') WHERE NOT NEW.version > OLD.version;
    SELECT RAISE(ABORT, 'state must be explained by an event about the same subject')
    WHERE NOT EXISTS (SELECT 1 FROM event WHERE event_uuid = NEW.last_event_uuid
        AND org_uuid = NEW.org_uuid AND subject_type = NEW.subject_type
        AND subject_id = NEW.subject_id);
END;

CREATE TRIGGER state_no_delete BEFORE DELETE ON state
BEGIN SELECT RAISE(ABORT, 'state is never deleted'); END;

PRAGMA user_version = 4;
