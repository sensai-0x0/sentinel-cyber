# Plan 0007: Rust pipeline service (`sentineld`): ingest, S0, correlation, scoring, publish

- Status: **In progress**. Phase P1 (`crates/sentinel-pipeline`) is built and the P6a contract change has landed. The rule-format decisions D1–D7 were made before P2 (2026-12-04) and are not built yet. See Status at the end.
  When this plan was written there was no fingerprint engine, no
  correlation, no scoring and no service binary. What exists: `sentinel-core` (UDM v2 types, IDs,
  integrity), `sentinel-normalise` (six Windows mappings, `Registry`, `DeadLetterKind`),
  `sentinel-ingest` (OpenSearch client construction only), `sentinel-bus` (topology declaration only),
  `sentinel-eval` (validate, score).
- Decisions:
  - **ADR 0009, Accepted 2026-12-03:** staged process, epoch commits, signal log, event time with a
    Critical bypass, one replica, dead-letter publishing, OpenSearch tailing, upsert. It builds on
    ADR 0002, 0003, 0005, 0006 and 0008.
  - **ADR 0013, Proposed 2026-12-04:** the fingerprint rule format decisions D1–D7 made before P2
    (§4.4, §4.6, §4.7). It becomes Accepted when the lead merges them.
  - **Decided by the lead on 2026-12-04:** P0 shipped the PsExec sequence at `high`. Later the same
    day the lead revised it: P0b drops the floor to `medium` (DA-R2, option a). The reference
    incident's Critical comes from its LSASS and C2 base plus the §4.6 raises.
  - **Decided by the user on 2026-12-03:**
    - rules and configuration are JSON;
    - scenario indicators feed the pipeline as intel;
    - Critical bypasses the reorder buffer;
    - one replica.
- Related plans:
  - **Plan 0006** (source normalisation; in progress in parallel) changes `Registry` dispatch and adds
    OCSF classes. §10 says which phases wait for it.
  - **Plan 0004** (cascade): this plan delivers its items 3 (predicate compiler and loader) and
    4 (sequence engine), the simple form of item 2 (atomic matching with a hash set), and the S1
    interface that item 9 implements. Plan 0004 keeps items 1, 2 (the xor filter and Aho-Corasick
    optimisation), 5–8 and 10–13.
  - **Plan 0003** (evaluation) measures the result.

## Goal
One Rust service that reads `sentinel.raw` or OpenSearch and turns every record into one of two
outcomes, with nothing silently lost. Either the record is a member of a correct, closed, explained
incident bundle on `sentinel.incidents`, or it is a dead letter with a typed reason. The service keeps
up with the S0 budget and passes the `sentinel-eval` gates on `siem/incoming/synthetic`.

## Scope
**In**
- Sources: AMQP, OpenSearch, in-memory.
- Batching, flow control and the commit protocol.
- Decode and size check, normalise, entities, S0 atomic, behavioural and sequence matching.
- Correlation, scoring and the S1 interface.
- Bundle building and publishing, including the Critical bypass.
- Dead letters, the signal log and recovery.
- The `sentineld` binary: config, TLS, health, metrics, logging, shutdown, and `replay --dry-run`.
- Benchmarks and tests.
- The fingerprint rule format (JSON) and its loader. Rule *content* comes from `detection-engineer`.

**Out**
- These parts of plan 0004 stay there:
  - content decoding (item 1);
  - risk accumulation, allow-lists and the two-key rule (item 5);
  - rarity sketches (item 6, the statistical layer evaluator);
  - storm coalescing beyond per-event findings (item 7);
  - the ONNX scorer (item 9).
- Horizontal scale-out (ADR 0009 §5).
- OpenTelemetry export. The `traceparent` header is carried, but no exporter is added.
- `deploy/docker-compose.yml`, which does not exist yet (see open question 12).

## Invariants touched, and how the design keeps them
| # | Invariant | How it is kept |
|---|---|---|
| 1 | Never silently drop a Critical | Ack only after the output is durable (§3.3). Every failure path in §5 ends in one of two places: a forwarded incident at rule severity with a reason, or a dead letter with a typed reason. The signal log survives crashes. A publish is retried forever, and while it fails the pipeline applies back-pressure. A Critical is published provisionally without waiting for the reorder window (§3.2). |
| 2 | Only High and Critical reach OpenCTI; incidents carry all members | Routing goes through `sentinel_bus::routing_key`. Medium is published for analysis, and only High and Critical bind to the OpenCTI queue. Low findings join incidents as members. |
| 3 | Nothing left behind | The bundle builder derives entities, indicators and chain from the member events and findings, so closure holds by construction. `check_integrity` runs on every bundle. Normalisation keeps `unmapped` and `raw_data` (unchanged). Oversized incidents roll over; members are never dropped. |
| 4 | Every incident explains itself | Triage reasons are `NonEmpty`, built from the seed finding first. Every raise, late arrival, fault, provisional publish and integrity code adds a reason. |
| 5 | Severity is monotonic | Scoring is max-plus-bounded-raises over monotone predicates (§4.6). A property test checks it. A published severity is a floor for every later revision, the provisional Critical revision included. |
| 6 | Idempotent everywhere | IDs come from `sentinel_core::udm::ids`. Member sets are keyed by ID. Redelivery and replay upsert. |
| 7 | Event content is hostile | No content in logs, metrics labels, dead-letter reasons, titles or triage reasons (§4.8). Regexes use the `regex` crate only. Size limits apply before any parse. |
| 8 | One canonical model | Two additive contract changes (dead-letter headers, optional `revision`) go through `/contract-change`. `verdict_id` and `correlation_uid` are already in the schema. |
| 9 | Synthetic stays synthetic | State is partitioned by origin, so no incident mixes origins. Bundles carry their origin. The connector enforces the policy (unchanged). |
| 10 | Ground truth stays restricted | Pipeline crates never read `scenario.json` or the `Scenario` type, and a test enforces it (§8.4). The end-to-end test feeds the pipeline two inputs only: raw records and an intel feed, each merged across all scenarios. Which events belong to which scenario is never pipeline input (§8.2). |
| 11 | `pycti` == server | Not touched. |

## Design

### 1. Crates and module boundaries

```
sentinel-core ◄── sentinel-normalise ◄─┐
      ▲      ◄── sentinel-fingerprint ◄─┤
      └──────◄── sentinel-correlate  ◄──┴── sentinel-pipeline ◄── sentinel-bus ◄──┐
                                                ▲              ◄── sentinel-ingest ◄┴── sentineld (bin)
                                                └── (dev) sentinel-eval
```

| Crate | Pure? | Holds |
|---|---|---|
| `sentinel-core` | yes | Adds `score` (the pure severity function and reason builders) and `udm::build` (the bundle builder, closed by construction). |
| `sentinel-normalise` | yes | Unchanged here. Plan 0006 extends it. |
| `sentinel-fingerprint` (new) | yes | The rule model, a JSON loader from `&str` (`serde_json`), a compiler to typed predicates, the atomic matcher, the behavioural evaluator, the sequence engine and the OCSF field-accessor table. No filesystem: the caller passes the text in. |
| `sentinel-correlate` (new) | yes | Entity extraction and enrichment, the reorder buffer and watermark, the correlator (incidents, merge, rollover, eviction), the dry-run overlay for the Critical bypass, the S1 trait, and `Signal`/`Revision` types. Time is passed in as event-time `u64` ms. |
| `sentinel-pipeline` (new) | no (tokio) | The `Source` and `Sink` traits; `MemorySource` and `MemorySink`; the batcher; the worker pool; the in-order merge; the stateful-thread driver; the commit controller; the signal log; dead-letter types; config structs; the metrics registry; health state. There are no network clients here, so the whole pipeline runs in tests without a broker. |
| `sentinel-bus` | no | Existing topology code, plus `AmqpSource` and `AmqpSink`. The latter does publisher confirms, `mandatory`, and dead-letter publishing. |
| `sentinel-ingest` | no | Existing client code, plus `OpenSearchSource` (PIT, `search_after`, checkpoint). |
| `sentineld` (new, bin) | no | `main`, CLI (`run`, `replay --dry-run`, `check-config`, `check-rules`), JSON config and env loading, TLS policy, the HTTP endpoint (`/healthz`, `/readyz`, `/metrics`), signals and shutdown. `anyhow` only here. |

The `sentinel-pipeline` → bus/ingest direction keeps the pipeline generic over `S: Source, K: Sink`.
The network crates implement the traits, and only `sentineld` wires concrete types. Pure crates
never depend on `tokio`, `lapin`, `opensearch`, the filesystem or a clock. `performance.md`'s
path list gains `crates/sentinel-correlate/**` and `crates/sentinel-pipeline/**`. That rule edit
lands with phase P1, made by the lead: `.agents/` is outside every maker agent's scope.

### 2. Sources

#### 2.1 The trait (in `sentinel-pipeline`)
```rust
pub trait Source: Send {
    /// Up to `limits.max_records`, returning at most `limits.max_wait` after the first record.
    /// `Ok(None)` = end of stream (finite sources only).
    fn next_batch(&mut self, limits: BatchLimits)
        -> impl Future<Output = Result<Option<SourceBatch>, SourceError>> + Send;
    /// Make every record in batches up to and including `token` durable as processed.
    fn commit(&mut self, token: CommitToken)
        -> impl Future<Output = Result<(), SourceError>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = Result<(), SourceError>> + Send;
    fn health(&self) -> SourceHealth;
}
pub struct SourceBatch { pub seq: u64, pub records: Vec<InputRecord>, pub commit: CommitToken }
pub struct InputRecord { pub body: Vec<u8>, pub meta: RecordMeta }
pub struct RecordMeta {
    pub routing_key: Option<String>,   // AMQP only; validated, never logged raw
    pub udm_version: Option<String>,   // x-udm-version header; None for OpenSearch (source-trusted)
    pub content_type: Option<String>,
    pub delivery_count: Option<u32>,   // x-delivery-count; None on first delivery
    pub redelivered: bool,
}
#[non_exhaustive]
pub enum CommitToken { Amqp { generation: u64, delivery_tag: u64 }, OpenSearch(Cursor), Memory(u64) }
```
`impl Future + Send` is used rather than `async fn`, so the futures can be named `Send` (the
`async_fn_in_trait` lint).

#### 2.2 `AmqpSource` (`sentinel-bus`)
- One connection with two channels: consume and publish (§3.6). Consume `sentinel.raw.normalise`
  with `no_ack = false`.
  - `basic.qos(prefetch)`; the default is 4096 and it must be ≥ 2 × `batch.max_records`. Startup
    validates this.
  - Exclusive consumer if the broker accepts it on a quorum queue (ADR 0009 §5; proved in IT-3).
- Per delivery, before any parse, `classify(meta, body_len) -> Accept | DeadLetter(kind)` checks:
  1. `x-udm-version` is absent or not `"2"` → `unsupported_version` (replayable once a reader exists).
  2. `content_type` ≠ `sentinel_bus::CONTENT_TYPE` → `malformed`.
  3. Body > `max_record_bytes` → `oversized`.
  4. `delivery_count ≥ DELIVERY_LIMIT − 1` (the last delivery before the broker's own dead-lettering)
     → the record is marked **suspect** and processed in isolation (§5.3).

  `classify` is a pure function in `sentinel-pipeline`, so it is unit-tested without a broker.
- `classify` refuses a routing key that is not `raw.` followed by a valid source type (at most 64
  bytes). After the envelope parse and before any normaliser runs (`Registry::normalise_slice_routed`,
  no second parse), the routed source type must equal `sentinelsourcetype`. A mismatch is `malformed`
  (`NormaliseError::SourceTypeMismatch`). It is a spoofing or bug signal.
- Commit: `basic.ack(delivery_tag, multiple = true)`, only if the token's `generation` equals the
  current channel generation. After a reconnect, the stale tags are void. The broker redelivers
  those messages, and they upsert.
- Reconnect with backoff (§5.4). Each connect declares the topology with a timeout, or checks it
  passively where the user lacks configure permission (open question 9).
- `x-delivery-count` semantics differ across RabbitMQ versions. IT-2 pins the behaviour of the
  broker in the local stack, and the code reads the header without assuming it is present.

#### 2.3 `OpenSearchSource` (`sentinel-ingest`)
- Index patterns map to `sentinelsourcetype` through the `opensearch.indices` section of the
  `sentineld` JSON config (§6.2). Each record becomes a RawRecord CloudEvent with these fields:
  - `id` = `log_id(index, _id)`;
  - `subject` = `<index>/<_id>`;
  - `time` = `@timestamp`;
  - `type` = `RawEventType::for_source`;
  - `sentinelorigin` = the configured origin (default `production`);
  - `data` = `_source`, verbatim.

  The record is then serialised to bytes, so the AMQP and OpenSearch paths run the same decode and
  normalise code (ADR 0005).
- Tailing follows ADR 0009 §7. Each pass:
  1. Open a PIT (`keep_alive` 2 m).
  2. Page `search_after` with sort [`cursor_field`, `_shard_doc`] and `page_size` 2000. The filter is
     `cursor_field >= checkpoint` and `cursor_field < now − settle_lag` (default 5 s).
  3. Close the PIT when a page returns fewer hits than `page_size`.
  4. Sleep `poll_interval` (default 1 s).
- Every request extends the keep-alive. If back-pressure holds the reader longer than the
  keep-alive, the PIT expires. The source detects this from the error type, never by matching
  message text. It opens a new PIT and resumes from the **committed** checkpoint, re-reading
  uncommitted records, which upsert.
- PITs are closed on shutdown and on pass end. A failed close is logged; the server expires the PIT.
- Checkpoint: per index pattern, `{cursor_field, value}`, with no PIT-specific part. It is written
  atomically at commit: write a temp file, `fsync`, rename, `fsync` the directory.
- Read-only credentials:
  - A role with `read` and PIT create/delete on the configured patterns only. Verify the action names
    against the deployed OpenSearch Security plugin.
  - No write, no index admin.
  - The checkpoint is local, never in OpenSearch.
- Queries are built with typed `serde_json::json!` values, never `format!` (security.md).

#### 2.4 `MemorySource` (`sentinel-pipeline`)
- It is built from a `Vec<Vec<u8>>` or from NDJSON files (`replay`). Its `CommitToken::Memory(offset)`
  is recorded so tests can assert exactly what was committed.
- Options:
  - shuffle, with a fixed RNG input given by the test, to test ordering;
  - duplicate injection;
  - a `fail_commit_at` hook for crash tests;
  - finite end of stream.

### 3. Batching and flow control

#### 3.1 Stages and channels (all `tokio::sync::mpsc` bounded; no unbounded channel anywhere)
```
source task ──(2×W batches)──► W worker threads ──(2×W batches)──► merge (by batch seq)
   ──(64 batches)──► stateful thread ──(1024 commit items)──► commit controller ──► Sink ──► source.commit
```
- Worker threads and the stateful thread are `std::thread`s that call `blocking_recv` and
  `blocking_send`. The tokio runtime is never blocked, and no `rayon` is needed.
- W defaults to `available_parallelism() − 2`, at least 1. Set it explicitly in production.
- **Micro-batches per stage:**

  | Stage | Default limits |
  |---|---|
  | Source | `batch.max_records` 512 or `batch.max_wait` 20 ms |
  | Workers | whole batches |
  | Stateful thread | whole batches |
  | Commit | an epoch: `commit.interval` 250 ms or `commit.max_records` 8192 (ADR 0009 §2); also closed at once by a provisional Critical |
  | Publish | all of an epoch's revisions are pipelined on one channel, then all confirms are awaited |

- **Back-pressure:**
  - A full channel blocks its sender, up to the source.
  - AMQP: unacked deliveries reach prefetch and the broker stops sending.
  - OpenSearch: the next page is requested only after the previous batch is accepted.
  - The time each sender spends blocked is a metric (§6.6). Being blocked longer than
    `readiness.max_blocked` (default 60 s) makes `/readyz` fail.
- A lint test in `sentinel-pipeline` fails if `unbounded_channel` or `UnboundedSender` appears
  anywhere under `crates/`.

#### 3.2 Order
- **Input:** no order is guaranteed (redelivery, shippers, multiple sources).
- **Through the workers:** the merge reassembles batches in source sequence. The stateful thread
  therefore sees signals in arrival order, and the signal log records that order. Its buffer holds at
  most 2×W batches.
- **Into state:** the reorder buffer releases signals in `(time, event uid)` order once the watermark
  passes them (ADR 0009 §4). With `reorder.lateness` L (default 2 s), any arrival permutation whose
  disorder stays within L gives byte-identical final bundles (property test P4-c).
- **Critical bypass (ADR 0009 §4):**
  - Candidate signals (a finding with floor ≥ High, or a match on a sequence rule's last step) get a
    dry run on a scratch overlay of the touched state.
  - If the dry run scores Critical, the overlay incident is published at once as a provisional
    revision, with the reason "provisional: published before the reorder window closed", and the
    epoch closes.
  - The main state is untouched, and the signal is processed again in order. The final revision
    upserts the same ID and is byte-identical to the no-bypass run.
  - If the final incident gets a different ID (an earlier joining finding arrived late, within L),
    the provisional incident is republished once with `verdict_id` 10 (Duplicate) and
    `correlation_uid` = the final ID. Its members and severity are unchanged.
  - Provisional records are capped at `bypass.max_pending` (1024). When the cap is full, a candidate
    takes the normal path, delayed by at most L. `sentinel_bypass_total{outcome}` counts
    `published`, `same_id`, `superseded` and `capped`.
- **Late signals** (time < watermark) are processed on arrival, never dropped. Each one:
  - joins any open incident whose correlation window covers it;
  - adds the reason "late event: arrived after the reorder window";
  - is counted in `sentinel_late_events_total`.

  If the incident it would have joined has already been evicted, it opens a new incident and adds
  the reason "state for this window was evicted".
- **Buffer overflow:** the buffer is capped at `reorder.max_signals` (100k). When full, it releases
  its earliest signal early. Only determinism suffers, never membership.
  `sentinel_reorder_overflow_total` counts it.
- **Future-dated events:** if `time > now + max_future_skew` (5 min, live mode only), the event is
  processed normally and gets a reason. It does not advance the watermark.
- **Clock skew between hosts:** sequence steps may be out of order by up to `sequence.skew_tolerance`
  (default 1 s) and still count as ordered.
- **Chain order** in a bundle is always rebuilt by sorting on `first_seen` (ties by technique ID), so
  `chain_out_of_order` cannot occur by construction.
- **Output:** revisions of one incident are published in increasing order on one channel. Downstream
  redelivery may reorder them. That is safe because revisions only grow (ADR 0009 §8).

#### 3.3 Commit protocol (at-least-once)
This is ADR 0009 §2. At the end of epoch *e*, the commit controller does the following, in order:

1. Wait until the signal log is `fsync`ed for *e*.
2. Publish the dead letters from *e* and await their confirms.
3. Publish the latest revision of every incident made dirty in *e* (Medium or higher, provisional
   revisions included) and await the confirms.
4. Append `published{incident, revision, severity}` records and a `commit{e}` record to the signal
   log. This write does not need its own `fsync`: if it is lost, recovery republishes, which upserts.
5. Call `source.commit(last token of e)`.
6. Prune the signal log (§3.5).

Commits are strictly ordered. If any step fails, it retries (§5.4), and nothing later in the epoch is
acked. A record is acked only when one of these is durable:
- its dead letter;
- or its effect: it was not a signal, or it was a signal in the log and every incident it changed is
  published.

#### 3.4 Idempotency
| Object | ID |
|---|---|
| Event | `event_id_from_log(log_id)` |
| Entity | `entity_id(type, key)` |
| Finding | `finding_id(fingerprint, version, sorted event ids)` |
| Incident | `incident_id(seed finding)` |
| Indicator | STIX ID from the intel |

Dedup happens:
- in the correlator, where member sets are `BTreeMap`s keyed by ID;
- in the sequence engine, where per-key buffers are deduplicated by event uid;
- in the finding set, by finding ID.

A duplicate whose first copy has been evicted can produce a duplicate finding or incident. That case
is bounded, counted (`sentinel_state_evictions_total`) and documented.

#### 3.5 Signal log (`sentinel-pipeline::wal`)
- **Records:** NDJSON lines `{"v":1,"kind":"signal"|"published"|"commit",...}`. A `signal` record holds:
  - the OCSF event;
  - its entity refs;
  - its rule hits (IDs and versions only);
  - source meta: source type, origin, `traceparent`, log ID.

  Delivery tags are not stored.
- **Segments:** a segment closes at 64 MiB or 1 h.
- **Pruning after every commit** (ADR 0009 §3):
  - A segment whose signals are all unreferenced is deleted. Live state is open incidents, sequence
    buffers, the reorder buffer and pending provisional records.
  - A segment that is more than half dead has its live signals and the latest `published` record per
    live incident copied into the current segment. Then it is deleted.
  - `wal.max_bytes` (default 4 GiB) forces early deletion of the oldest segment, with a warning and
    a metric.
- **Recovery:**
  1. Read the segments in order.
  2. Ignore anything after the last `commit` record; that is a torn tail.
  3. Replay the signals through the reorder buffer and the stateful thread, with publishing
     suppressed for `(incident, revision)` pairs already recorded. No bypass runs during replay.
  4. Publish what differs.
  5. Then mark ready and start the source.
- **Security:** event content at rest (ADR 0009 §3).
  - The log sits on an **encrypted host volume** mounted only into the pipeline. Encryption is a
    deployment requirement; the service does not encrypt the log itself.
  - The directory must be mode `0700`, or the service refuses to start.
  - Nothing else reads the log.

#### 3.6 Publishing (`AmqpSink`)
- The publish channel runs in confirm mode (`confirm_select`).
- `basic_publish` to `sentinel.incidents` with:
  - routing key from `sentinel_bus::incidents_routing_key(severity)` (`None` = do not publish);
  - `mandatory = true`;
  - `message_id` = incident ID;
  - `delivery_mode` = 2;
  - `content_type` = `CONTENT_TYPE`;
  - headers `x-udm-version: "2"` and `traceparent` (the seed event's, when present).
- **Body:** an `IncidentMessage` with:
  - `type` = `Correlated`;
  - `source` = `/sentinel/correlate`;
  - `subject` = incident ID;
  - `time` = the incident's `end_time`, which is deterministic;
  - `sentinelorigin` = the bundle origin;
  - `data` = the bundle.
- `mandatory = true` turns "no queue bound" into a returned message, which is treated as a publish
  failure (§5.4). Otherwise the broker would confirm and silently drop it.
- Dead letters go to `sentinel.raw.dlx` on the same channel, with the ADR 0009 §6 headers and the
  original body, after the topology contract change (phase P6a). Until P6a lands, the fallback is
  `basic.reject(requeue=false)` plus a structured log line `{log_id, kind, reason}`.

### 4. Stages (each a pure function or state machine with its own tests)

#### 4.1 Decode and size check (worker; `sentinel-pipeline::decode`, pure)
`classify` (§2.2), then `Registry::normalise_slice(body)`. That call checks the size before any
parse, rejects invalid UTF-8 and parses the envelope borrowed.

The pipeline reaches the registry through one adapter trait:
```rust
pub trait Normalise: Send + Sync {
    fn normalise(&self, body: &[u8]) -> Result<OcsfEvent, NormaliseError>;
}
```
Plan 0006's dispatch change therefore touches only the adapter impl. Content decoding (base64 and
UTF-16LE PowerShell, NFKC, zero-width stripping) is plan 0004 item 1. Its output slot is
`Signal.decoded`, and predicates with `"on": ["original", "decoded"]` use it once it exists.

#### 4.2 Normalise (worker)
`NormaliseError::dead_letter_kind()` maps to `unsupported`, `malformed` or `oversized`, with
`dead_letter_reason()` as the reason text. Both are already content-free and tested.

#### 4.3 Entities and enrichment (worker; `sentinel-correlate::entities`, pure)
- Each OCSF `observable` becomes an entity:
  - type = the inverse of `EntityType::observable_type` (`type_id` → `EntityType`);
  - key = `observable.value`, which is already the normalised key (plan 0002);
  - ID = `ids::entity_id(type, key)`.
- The map must be total over every observable type a normaliser emits. Otherwise integrity fails
  with `event_entity_unresolved`. A test runs every normaliser vector, the plan 0006 vectors included,
  and asserts that every observable maps.
- Enrichment: `criticality` comes from an **inventory** JSON file (host key → tier; user key → tier
  and service-account flag). It is loaded at start and reloaded on change. A bad file keeps the
  previous snapshot and sets a metric. Unknown keys get `Unknown`. The inventory is organisation
  knowledge, not a label (open question 11 covers its source).
- Entity IDs are interned as `u128`, from the UUID, inside the state maps.

#### 4.4 S0 fingerprinting (`sentinel-fingerprint`, pure)

**Rule format.** Rules are JSON (user decision, 2026-12-03), parsed with `serde_json`. No YAML crate
is added.
- `detection-engineer` owns them: one rule per file at `fingerprints/rules/<layer>/<id>.json`.
- `fingerprints/README.md` pins the library to ATT&CK v20.1 and ATLAS 2026.11.
- `fingerprints/rule.schema.json` (JSON Schema 2020-12) describes the format.
- The Rust types are `#[serde(deny_unknown_fields)]`: rules are Sentinel-owned objects.

```json
{
  "id": "fp-cred-lsass-dump",
  "version": 1,
  "layer": "behavioural",
  "title": "LSASS memory dumped",
  "description": "Process opened lsass.exe with full access rights.",
  "attack": [{ "technique": "T1003.001", "tactic": "TA0006" }],
  "confidence": 80,
  "severity_floor": "high",
  "references": ["https://attack.mitre.org/techniques/T1003/001/"],
  "notes": { "false_positives": ["Backup agents that open LSASS with full access."] },
  "match": {
    "class": "process_activity",
    "activity": ["open"],
    "all": [
      { "field": "process.file.name", "op": "equals_ci", "value": "lsass.exe" },
      { "field": "actual_permissions", "op": "mask_any", "value": 4112 }
    ],
    "none": [
      { "field": "actor.process.file.name", "op": "in_ci", "value": ["allowed-backup-agent.exe"] }
    ]
  },
  "step_only": false
}
```

| Field | Rule |
|---|---|
| `id` | `^fp-[a-z0-9]+(-[a-z0-9]+)*$`, stable forever |
| `version` | positive integer. Bump it on **any** change to a hashed field (D4), because finding IDs include it. |
| `layer` | `atomic` \| `behavioural` \| `sequence` \| `statistical` |
| `title`, `description` | Trusted text that reaches OpenCTI. Say what the rule detects, for an analyst. Never false-positive, evasion or tuning notes (D5). Not hashed (D4). |
| `references` | at least one `https://` URL. Not hashed (D4). |
| `notes` | optional and **never published** (D5). A closed object; each of `false_positives`, `evasions` and `limits` is an array of non-empty strings. Not hashed (D4). |
| `attack` | At least one entry; sub-techniques where they exist (detection-engineering.md); ATT&CK or ATLAS. In a sequence rule every entry also has `step` (D1). |
| `confidence` | 0..=100, base confidence |
| `severity_floor` | `informational` \| `low` \| `medium` \| `high` \| `critical` (`critical` = Critical floor, ADR 0008) |
| `match` | behavioural only. `class` and `activity` use OCSF names (here 1007 and Open). Integers are decimal; 4112 is `0x1010`. |
| `step_only` | **required** in every layer (D4: defaults are not filled before hashing). `true` = feeds sequences and makes no finding alone; only a behavioural rule may set it. |

- **Operators:** `equals`, `equals_ci`, `in`, `in_ci`, `contains_ci`, `starts_with_ci`,
  `ends_with_ci`, `regex`, `exists`, `mask_any`, `mask_all`, `gt`, `lt`, `cidr`, and `any`/`all`/`none`
  groups.
  - `regex` uses the `regex` crate, with `size_limit` and `dfa_size_limit` set at compile time.
  - `_ci` means Unicode simple case folding.
  - Every `contains_ci` literal for one field across all rules compiles into one Aho-Corasick
    automaton per field.
- **Fields** are OCSF attribute paths, or `unmapped.<key>`. At load each path resolves through a
  per-class accessor table to a typed accessor (`fn(&OcsfEvent) -> Field<'_>`).
  - **`unmapped` paths (contract-guardian L3, 2026-12-04).** `unmapped` is a flat object.
    - Its keys are source paths with each segment escaped as in plan 0006 decision 9: `~` → `~0`,
      then `.` → `~1`, with segments joined by `.`. So `winlog.event_data.TargetLogonId` is one key,
      and a top-level source key `a.b` is `a~1b`.
    - A rule path is `unmapped.` followed by exactly one such key. It is looked up once, as a flat
      key, and never walked.
    - The gate (`check_rules.py`) and the loader reject a path that cannot be one escaped key: an
      empty segment, or a `~` not followed by `0` or `1`.
  - An unknown (class, path), or an operator that does not fit the field's type, is a **load error**.
    A rule can never be silently always-false (plan 0004 item 3).
  - The accessor table is the one exhaustive `match` on `OcsfEvent`. When plan 0006 adds classes,
    the build breaks in exactly that file.
- **`atomic`** (D3, decided 2026-12-04):
  ```json
  {
    "atomic": {
      "fields": ["dst_endpoint.ip"],
      "observable_types": ["ipv4-addr", "ipv6-addr"],
      "kill_chain_phases": [{ "kill_chain_name": "mitre-attack", "phase_name": "command-and-control" }],
      "min_confidence": 50
    }
  }
  ```
  - It matches field values against the **intel feed**: STIX 2.1 `indicator` objects with simple
    equality patterns, loaded from `intel.paths` (NDJSON).
  - **`observable_types`** (required) lists the STIX cyber-observable types whose patterns the rule
    compares (`ipv4-addr`, `domain-name`, ...). It replaces P0's `indicator_types`. That name
    collides with STIX 2.1 `indicator.indicator_types` (`malicious-activity`, `benign`, ...), so it is
    not used anywhere in the rule format; `deny_unknown_fields` refuses it.
  - **STIX type → entity type, pinned (contract-guardian L5).** The table lives in
    `sentinel-fingerprint`, and a unit test pins it. Any other STIX type is a load error until it is
    added here.

    | STIX cyber-observable type | `EntityType` | Value comparison |
    |---|---|---|
    | `ipv4-addr`, `ipv6-addr` | `ip` | after `normalise_key(ip, ·)` |
    | `domain-name` | `domain` | after `normalise_key(domain, ·)` |
    | `url` | `url` | after `normalise_key(url, ·)` |

    A future `cloud_resource` row compares values lower-cased on both sides, not through
    `normalise_key`. `normalise_key` only trims a `cloud_resource` key, while the Azure mapping
    lower-cases it (ADR 0012 §2).
    - The loader checks that every rule `field` belongs to the entity type of one of its
      `observable_types`.
  - **Optional rule filters:**
    - `min_confidence` (0..=100): the indicator's `confidence` must be at least this. An indicator
      without `confidence` does not pass a `min_confidence` filter.
    - `kill_chain_phases`: the indicator must share at least one `{kill_chain_name, phase_name}`.
      - **Stated limitation (detection-auditor F-d).** An indicator with no `kill_chain_phases` matches
        no phase-filtered rule.
      - The matcher counts every indicator that a field value matched but the rule's filters
        excluded, in `sentinel_indicator_unmatched_by_filters_total{rule, filter}`.
      - A feed whose C2 indicators lack phases shows up there, not as silence.
    - The values are `detection-engineer`'s. The 50 above is only an example.
  - **Always enforced by the matcher**, whatever the rule says (plan 0003 §2, intel class):
    - validity in **event time**: `valid_from` ≤ event time < `valid_until`, with no upper bound when
      `valid_until` is absent. Event time, not wall time, keeps replays deterministic and stops stale
      IOCs from matching new events.
    - **Origin (invariant 9; detection-auditor F-d, decided 2026-12-04).**
      - The indicator's `origin:` label equals the event's origin.
      - An indicator with no `origin:` label never matches. It is counted at load in
        `sentinel_indicator_origin_missing_total`.
      - `stix.Indicator` already requires exactly one origin label, so this guards against bad feed
        files, not valid ones.
      - Stamping origin on import is owned by the intel feedback job: opencti-integrator, plan 0005
        P5 (`threat-intel/config/feedback.yaml`; planned, not built). It writes the snapshot
        `intel.paths` reads (open question 10).
    - **Revoked and benign.** An indicator with `revoked: true`, or whose `indicator_types` include
      `benign`, is never loaded for matching. It is counted in
      `sentinel_indicator_excluded_total{reason}`.
      - `stix.Indicator` has no `revoked` today (contract-guardian M2). A `/contract-change` adds it
        before P2 merges; see the **P2-pre** row.
      - Until then, and after it for robustness, only an absent `revoked` or JSON `false` counts as
        not revoked. Any other value (`true`, a string, a number, `null`) excludes the indicator,
        with `reason="revoked"`.
  - **One finding per (rule, event).** It cites every matching indicator, sorted by ID. Its
    `confidence_score` is the minimum of the rule's `confidence` and the highest matching indicator
    `confidence`, or the rule's `confidence` when no matching indicator has one.
  - **Techniques come from the rule, never from the indicator (v1).**
    - The runtime cannot check that an ATT&CK ID from intel exists, or which tactic it has; only the
      `fingerprints` gate can.
    - Intel can be wrong or poisoned, and the chain reaches OpenCTI.
    - So "every IP indicator becomes T1071.001 at High" is fixed by scope, not by copying:
      `fp-c2-indicator-ip` gains `kill_chain_phases: command-and-control`. Other indicator kinds need
      their own reviewed rules.
    - Indicator-derived techniques are open question 18.
  - A hit sets `osint[].uid` = the indicator ID, and the bundle carries that indicator (closure:
    `finding_intel_unresolved`).
  - The feed reloads on change and swaps an `Arc` atomically. A bad file keeps the previous snapshot.
    v1 uses a `HashMap`; plan 0004 item 2 adds the xor filter and Aho-Corasick.
  - In production the feed is OpenCTI intel from the feedback job. In the harness it is the scenarios'
    `indicators.ndjson` (§8.2).
- **`sequence`** (D1 and D2, decided 2026-12-04):
  ```json
  {
    "attack": [
      { "technique": "T1078.002", "tactic": "TA0004", "step": 0 },
      { "technique": "T1021.002", "tactic": "TA0008", "step": 1 },
      { "technique": "T1569.002", "tactic": "TA0002", "step": 2 }
    ],
    "severity_floor": "medium",
    "sequence": {
      "by": "host",
      "window_secs": 900,
      "order": "strict",
      "steps": [
        { "ref": "fp-lat-ntlm-network-logon",       "key": "device.hostname", "join": { "session": "session.uid" } },
        { "ref": "fp-lat-admin-share-access",       "key": "device.hostname", "join": { "session": "actor.session.uid" } },
        { "ref": "fp-exec-windows-service-install", "key": "device.hostname" }
      ]
    }
  }
  ```
  - `window_secs` is measured in event time, from the first step to the last.
  - `order` is `strict` or `any`.
  - Steps reference behavioural rules by ID, and those may be `step_only`. The loader rejects any
    cycle or unknown `ref`.
  - **Within one match, an event fills at most one step** (detection-auditor F-i).
    - The same event may still fill a step of another match. For example, a second PsExec in the
      same logon session reuses the step-0 logon and starts or completes its own match, with its own
      finding ID.
    - So a repeated chain is never left out.
  - **D1, per-step ATT&CK binding (auditor H6).**
    - **Problem.** All of a sequence finding's techniques used to get the first step's time, so the
      §4.7 tie-break ordered the reference chain T1021.002 > T1078.002 > T1569.002. `in_order` in
      `crates/sentinel-eval/src/score.rs` expects T1078.002 first, so completeness would fail at P5.
    - **The rule.** In a sequence rule every `attack` entry has `step`, the 0-based index into
      `steps`. It is required there and forbidden in other layers. Every step has at least one
      entry. The loader checks `step < steps.len()`.
    - The sequence's techniques are its own claims about each step in this context. Step 0's rule
      (`fp-lat-ntlm-network-logon`) maps to T1550.002 alone, but in the chain the sequence claims
      T1078.002 for it. Step rules' own `attack` entries are not inherited.
    - **On the wire.** The sequence finding carries the binding in OCSF fields that already exist
      (OCSF 1.10.0 `related_event.attacks`; `ocsf.RelatedEvent` in `schemas/udm/v2/udm.schema.json`,
      `RelatedEvent` in both mirrors). `finding_info.related_events[i]` is step *i*'s event, in step
      order, and its `attacks` are the entries with `step: i`. `finding_info.attacks` is exactly
      their union, deduplicated. This is not a contract change.
    - Atomic and behavioural findings leave `related_events[].attacks` absent, as today. Both rules
      are pinned by the §8.1 P4-k builder test (contract-guardian L2).
    - Chain times and order follow in §4.7.
  - **D2, the key model.**
    - **Problem.** One observable name (`device.hostname`) was the whole key, so three unrelated
      steps on one host completed the chain, at the sequence's floor plus any §4.6 raises.
    - **`by` is an entity type** (`host`, `user`, `process`, `ip`, `service`, ...; `EntityType` in
      `sentinel-core`). It is the partition: state is per (rule, `by` entity).
    - **Each step names its `key`.** It is an **observable name** in that step's class that resolves
      to an entity of type `by`; equality is by entity ID. The two are separate fields because one
      entity type has different observable names by class. The user is `user` in Authentication
      (3002) and `actor.user` in SMB Activity (4006). A step whose event lacks that observable cannot
      fill the step.
    - **`join`** binds named variables to scalar field paths. Every step that binds a name must agree
      on the value: `equals_ci` semantics for strings, equality for integers. Steps that do not bind
      the name are unconstrained by it.
      - A name bound by only one step is a load error, because it would constrain nothing.
      - A step whose join field is absent or empty cannot fill the step: fail closed for the
        sequence. Each behavioural step still makes its own finding unless it is `step_only`.
      - This is **counted, never silent** (detection-auditor F-c). Each such step hit increments
        `sentinel_sequence_join_field_absent_total{rule, step}`. Both labels are bounded: rule IDs
        come from the loaded set, and steps are indices.
      - On the normaliser side, plan 0006's vector test checks that every windows-security 4624,
        4634 and 5140 vector with a logon ID emits the session field. So the counter measures sources
        that omit the field, not a mapping bug.
      - Names match `^[a-z][a-z0-9_]*$`.
    - **Multi-key is one partition plus joins**, never a composite partition key. Host plus user is
      `by: host` with a `user` join on the SID (`user.uid` / `actor.user.uid`) where steps carry it.
      A composite key would drop steps that have no user: a 7045 service install records only the
      service account.
    - **The reference sequence** joins steps 0 and 1 on the logon session: 4624 `TargetLogonId`
      equals 5140 `SubjectLogonId`.
      - Today both sit in `unmapped`.
      - Moving them into OCSF fields is a **mapping change under plan 0006** (contract-guardian M1
        and L4), not a plan 0007 normaliser edit. The plan 0006 change, "The session fields":
        - 4624 and 4634 `TargetLogonId` → `session.uid`;
        - 5140 `SubjectLogonId` → `actor.session.uid`;
        - it lands in step C3 (or follow-up C3a if C3 has merged);
        - C5 re-derives, and C7 implements and regenerates the reference scenario.
      - **P3 depends on C7** (§10).
      - Both typed mirrors already have these fields (`crates/sentinel-core/src/udm/events.rs:135`,
        `ocsf.rs:200`).
      - Step 2 is joined by host and window only; open question 19 covers a per-step gap.
    - **Load checks (contract-guardian M3).**
      - `by` is an `EntityType`.
      - Each `key` must be an observable name whose entity type is `by`. The loader resolves it with
        `sentinel-core`'s `entity_type_of_observable` over `OBSERVABLE_TYPES` (ADR 0012 §4 and §5,
        built in plan 0006 C2). At runtime, the step's entity is resolved the same way.
        `sentinel-fingerprint` keeps no entity-type table of its own; it is listed among ADR 0012
        §5's readers.
      - The accessor table records only which observable names each class emits, and their
        `type_id`. A test checks that list against every normaliser vector. The entity type is
        always derived from (name, `type_id`), never stored.
      - Each `join` path resolves in its step's class to a scalar of the same type across steps.
  - **Lead decisions (2026-12-04): the sequence's floor is `medium`.**
    - First decision: P0 ships it at `high`, not `critical`.
    - Revised the same day (detection-auditor DA-R2, option a): P0b drops it to `medium`, inside the
      planned version 3 bump.
    - Why: the steps (NTLM network logon, admin-share access, any service install) are also what
      software deployment does. Its benign look-alikes may complete the sequence, so they must stay
      below High (`expect: below_high`, D6), and a `high` floor would put them at High by itself.
    - The reference incident's Critical comes from its LSASS and C2 base (`high`) plus the §4.6
      raises (arithmetic in §4.6). It does not come from the sequence's floor.
    - No library rule has a `critical` floor.
- **`statistical`:** the format is defined (built-in `feature` name, `threshold`). The loader rejects
  `severity_floor: critical` for this layer (advisory only, detection-engineering.md). The evaluator
  is plan 0004 item 6; until then, loading such a rule is a load error ("layer not implemented").
- **Loading:**
  - At start, from `fingerprints/rules/**/*.json`. Any invalid rule refuses start. Running without a
    Critical rule would be silent, so a bad rule set stops the service.
  - `sentineld check-rules` runs the same loader in CI.
  - IDs are unique, versions are positive, and techniques and tactics parse as `TechniqueId` and
    `TacticId`. Existence in the pinned ATT&CK and ATLAS releases is checked by `verify.sh` (a new
    `fingerprints` gate), never at runtime.
- **Version discipline (D4, decided 2026-12-04).** `fingerprints/fingerprints.lock` has one line per
  rule: `id version sha256`. The `verify.sh` gate fails if a rule's hash changes and its version does
  not.
  - **What is hashed:** the rule **without** its top-level `title`, `description`, `references` and
    `notes`.
    - Why: finding IDs include the version, and incident IDs derive from the seed finding. Hashing
      prose would make a typo fix re-key every finding and incident, and duplicate them in OpenCTI.
    - The exclusion list is closed, so a new field counts as logic by default.
    - A change to an excluded field needs detection-auditor review (it reaches OpenCTI) but no
      version bump. A republished incident then upserts with the new text.
  - **Hash scheme line, and the one-time bump to v3** (detection-auditor F-g, decided 2026-12-04).
    - P0 merged the library at version 2, with a lock that hashes the whole document and is checked
      against a git baseline.
    - D4 changes what is hashed, so every hash changes. There is **no fold**: P0b bumps every rule
      once, from 2 to 3. P0b also changes logic (D1, D2, D3, and the sequence floor from DA-R2),
      so most rules need it anyway.
    - **The bump rides with a real change to every rule under the scheme-1 hash** (DA-Low).
      - P0b checks its rules against the develop lock, which is scheme 1 (whole-document hash). L-c
        allows only +1, and the gate refuses a version bumped without a hash change.
      - So every rule must change under scheme 1. Every rule gains `notes`: each P0 rule's
        `description` carries false-positive, evasion or limit text that D5 moves out. The sequence
        also gains `step`.
      - A rule with no such text gets a real `notes.limits` entry. No rule is bumped with an
        unchanged scheme-1 hash.
      - Then `--write-lock` writes the scheme-2 header and hashes.
    - The lock gains a header line `hash-scheme 2` before the rule lines. An absent line means scheme
      1, the P0 whole-document hash.
    - From then on, a scheme change is a migration, not a logic change:
      1. the gate checks every rule against the lock under the lock's own scheme;
      2. any rule that fails needs its bump as usual;
      3. `--write-lock` rewrites the hashes under the new scheme and the new header, with no version
         bumps.
    - The gate keeps each past scheme's projection function for that purpose.
  - **Canonical JSON** (Python `scripts/fingerprints/check_rules.py` and Rust `sentinel-fingerprint`
    must produce identical bytes):
    - UTF-8 with no BOM (a BOM is an error), no insignificant whitespace, separators `,` and `:`, and
      no trailing newline;
    - object keys sorted by Unicode code point at every depth. Rust sorts explicitly; it never relies
      on `serde_json::Map` order, which becomes insertion order if any crate in the workspace enables
      `serde_json/preserve_order` (feature unification);
    - a duplicate key anywhere is an error. Python uses `object_pairs_hook`. Rust uses a strict
      value type whose map visitor rejects a repeated key, because `serde_json::Value` keeps the last
      one;
    - numbers are integers within i64 (−2^63 ≤ n < 2^63), written as the shortest decimal, so `-0`
      is written `0`. Any float, exponent, `NaN`, `Infinity` or out-of-range integer is an error.
      `serde_json` reads integers above `i64::MAX` as `u64` and below `i64::MIN` as `f64`, and both
      are rejected;
    - strings escape only `"`, `\` and U+0000–U+001F: `\b \f \n \r \t` in short form, the rest as
      lowercase `\u00xx`. Every other character, U+007F and U+2028/U+2029 included, is written raw
      (Python `ensure_ascii=False`). A lone surrogate escape is an error;
    - `true`, `false` and `null` are written as such;
    - defaults are **not** filled in before hashing. So the schema makes every defaulted key
      required (today only `step_only`), and adding an explicit default cannot look like a logic
      change.
  - **Cross-language proof:** a shared vector file `scripts/fingerprints/testdata/canonical_vectors.json`
    holds input and expected SHA-256. It covers non-ASCII and astral-plane keys (`"Z"`, `"z"`, `"é"`,
    `"𝔸"`), control characters, U+2028, the i64 bounds, nesting, and the rejected cases (duplicate key,
    `1.0`, `2^63`, lone surrogate, BOM). The Python gate tests and a Rust test both read it. In P2,
    `crates/sentinel-fingerprint/tests/lock.rs` recomputes every line of `fingerprints/fingerprints.lock`
    from `fingerprints/rules/**` in Rust.
- **Unpublished engineering notes (D5, decided 2026-12-04).**
  - False-positive, evasion and tuning notes go in `notes` (field table above), never in
    `description`. Why: `description` reaches OpenCTI, which may be shared, and an evasion note there
    is a bypass guide.
  - The loader declares `notes` (because of `deny_unknown_fields`), checks its shape, and drops it.
    It never reaches a finding, bundle, log, metric or the connector.
  - Proving test (P2): a marker string in every rule's `notes` never appears in any finding, bundle,
    log line or `Debug` output.
- **Coverage stays outside the runtime.** The scenario links live in `fingerprints/coverage.json`,
  read only by `verify.sh`, `detection-auditor` and the P2 coverage test (§8.1; it reads
  `raw.ndjson` only). Runtime rule files must not name scenarios (evals.md: no labels or revealing
  scenario names in fingerprints).
- **Coverage slots (D6, decided 2026-12-04).** Each rule's entry has these slots. Each item is
  `{ "scenario", "events": [evt--...] }`; for a sequence rule, `events` is the whole step set.

  | Slot | Meaning | Extra keys |
  |---|---|---|
  | `true_positive` | the rule must match | none |
  | `true_negative` | an event of the rule's own kind (class, and activity where named) that must not match | none |
  | `look_alike` | benign activity an analyst would mistake for the attack (for example a deployment tool doing PsExec to a DC) | `expect` (detection-auditor DA-R1): `no_match` (the rule must not match; for a step rule, the sequence must not complete) or `below_high` (the rule may match, but the incident the scenario's events end up in must stay below High). `below_high` is allowed only for rules whose `severity_floor` is `medium` or below. |
  | `evasion` | an evasive variant from plan 0003 §2 | `expect`: `match` or `miss`. A `miss` names `covered_by` (a rule ID that matches it) or a reviewed `reason`. |
  | `edge_case` | one item from another plan 0003 §2 class | `class`: one of `data_shape`, `source_behaviour`, `volume_and_chaff`, `ai_targeted`, `intel`, `correlation`, `pipeline`; `expect`: `match` or `no_match` |
  | `gap` | an object, slot name → what is missing; allowed only for slots the current level does not require | none |

  The gate enforces a **level**. It is a constant in `scripts/fingerprints/check_rules.py`, and the PR
  that merges each phase raises it; detection-auditor checks that it was raised.

  | Level | Raised in the PR that merges | Requires, on top of the level before |
  |---|---|---|
  | `p0` (today) | P0 | `true_positive` ≥ 1 for every rule |
  | `p3` | P3, the first phase that can emit a finding with a Critical floor | `true_negative` ≥ 1 for every rule (no `gap` for it); `evasion` ≥ 1 for every sequence rule, each of its step rules and every rule with floor ≥ `high`; `look_alike` ≥ 3 for every **Critical-reachable** rule (below) whose floor is `critical` |
  | `p5` | P5, the first scored end-to-end run | `evasion` ≥ 1 and `edge_case` ≥ 1 for every rule; `look_alike` ≥ 1 for every rule that is not `step_only` (detection-auditor F-e); `look_alike` ≥ 3 for every Critical-reachable rule. The PsExec sequence's look-alikes include deployment over admin shares to a tier0 host. |
  | `publish` | the PR that first lets `sentineld` output reach the OpenCTI connector (P8 `run` with P6b) | no `gap` key anywhere; every `evasion` with `expect: miss` has `covered_by`, or a `reason` approved by detection-auditor. **Blocked until the harness has an inventory input** (open question 11; F-f below). |

  - **Critical-reachable** (detection-auditor F-e, DA-R3). A rule is Critical-reachable when its
    floor, taken as the base, plus the **maximum total raise** reaches Critical.
    - The maximum total raise is the sum of the sizes of every §4.6 raise whose "base ≥ X" condition
      that floor meets. Raises test the base, not the running severity, so they do not cascade.
    - `check_rules.py` reads the sizes and their base conditions from one constant,
      `MAX_TOTAL_RAISE`, which mirrors §4.6. A P4 test in `sentinel-core::score` asserts that the
      Rust values equal it.
    - Until P4 fixes the sizes, each raise counts as one step:
      - tier0 and intel corroboration need base ≥ Medium;
      - progression has no base condition.
    - So every rule with floor ≥ `medium` counts as Critical-reachable (Medium 3 + 3 steps ≥
      Critical 5).
    - A `low` floor meets only progression (Low 2 + 1 = Medium), and `informational` gives Low, so
      neither is reachable.
    - That is the conservative reading, and it is consistent with DA-R3.
    - evals.md asks for "≥ 3 benign look-alikes for a Critical fingerprint". A rule whose findings
      can end Critical through raises is one in practice.
  - **Which events count as look-alikes** (P0 audit L-e). For the ≥ 3 count, only events listed in
    the scenario's ground-truth `benign_refs` count. The gate rejects a `true_positive` event that
    is in `benign_refs`. The gate reads `benign_refs` itself; that is harness-side, and the runtime
    never reads them.
  - **The tier0 look-alike cannot fire in the P5 harness** (detection-auditor F-f). §8.2 feeds the
    pipeline records and intel only, so no entity is tier0 and the tier0 raise never runs.
    - A look-alike on a tier0 host therefore proves nothing at P5 about the tier0 raise.
    - `publish` stays blocked until the harness gains an inventory input (open question 11) and
      the tier0 look-alikes pass with it.
  - A `true_negative` is structural (the rule's own kind) and must not match. A `look_alike` is
    semantic (benign but similar). It must either not match (`expect: no_match`) or stay below High
    end to end (`expect: below_high`; DA-R1).
    - The coverage gate checks only the declared value:
      - `expect` is present and is one of the two;
      - `below_high` appears only on a rule whose floor is ≤ `medium`.
    - The P2 coverage test (`tests/coverage.rs`) checks `no_match` at stage S0.
    - The P5 harness judges `below_high`. The merged run's incident containing those events must
      have severity below High, which the benign-leakage gate also enforces for `benign_refs`
      events.
  - **P3's coverage scenarios start now** (detection-auditor F-j). Owner: detection-engineer, with
    `/new-scenario`. This work is a dependency of P3 (the `p3` level) and does not wait for P2.
    - Three look-alikes for `fp-lateral-admin-share-psexec`, all benign and all `expect: below_high`.
      The sequence may complete on them, because its floor is `medium` (DA-R2), but their incidents
      must stay below High:
      - software deployment over ADMIN$ with a service install;
      - a backup agent push;
      - an admin's PsExec to a tier0 host.

      They also count toward `p5`, and toward `publish` once the inventory exists.
      - On the tier0 host, the tier0 raise applies once the inventory is an input (F-f).
      - With today's candidate condition (tier0 with base ≥ Medium, at least one step), that
        look-alike would reach High and fail `below_high`.
      - This is open question 22. It must be resolved before `publish`.
    - True negatives for the four rules with a `gap` today:
      - `fp-c2-indicator-ip`: an outbound connection to a non-indicator address, and an inbound
        connection;
      - `fp-cred-lsass-memory-access`: a query-only open of lsass.exe, and a full-access open of
        another process;
      - `fp-exec-windows-service-install`: a service start or stop that is not a create;
      - `fp-lat-admin-share-access`: IPC$, SYSVOL and a named file share.
    - Evasions for the sequence, its three step rules and every rule with floor ≥ `high`. These
      include:
      - the session split (`f`);
      - the slow chain outside the window;
      - the Kerberos variant (open question 20);
      - LSASS targeted by process ID;
      - a renamed PowerShell host.
- **Known-threat catalogue (D7, auditor M11; decided 2026-12-04): retired in favour of the library.**
  - **The drift.**
    - `schemas/threats/known-threats.v1.json` and its mirrors
      (`crates/sentinel-fingerprint/src/known.rs`, `sentinel_udm.threats`) list
      `fp-pers-suspicious-service-install` (`known.rs:6-7, 196-209`; catalogue line 71), which P0
      did not author.
    - Four library IDs are missing from the catalogue: `fp-c2-indicator-ip`,
      `fp-cred-lsass-dump-command`, `fp-exec-windows-service-install` and
      `fp-lateral-admin-share-psexec`.
    - No check ties the two.
  - **Decision.** `fingerprints/rules/**` is the single source of fingerprint IDs, techniques and
    floors. The catalogue holds only stubs whose rule does not exist yet, and shrinks to nothing:
    1. **P0b (detection-engineer):** author `fp-pers-suspicious-service-install` as a JSON behavioural
       rule under the same ID, which the catalogue already published as stable. It is described
       below.
    2. **P2 (rust-pipeline-engineer and opencti-integrator, through `/contract-change`, since
       `schemas/` changes):**
       - delete from the catalogue, `known.rs` and `sentinel_udm.threats` the five entries that have
         JSON rules: `fp-cred-lsass-memory-access`, `fp-exec-powershell-encoded-command`,
         `fp-pers-suspicious-service-install`, `fp-lat-admin-share-access` and
         `fp-lat-ntlm-network-logon`;
       - in the same PR, add a **disjointness gate** in `scripts/fingerprints/check_rules.py`
         (detection-engineer): no ID is in both the catalogue and the library.
       - **No catalogue version bump** (contract-guardian L1). `known-threats.v1.schema.json` does
         not change: seven entries still satisfy its `minItems`, and its version const stays 1.
         The catalogue's `$comment` gains a changelog line with:
         - the date and the five IDs removed, each replaced by the library rule of the same ID;
         - the reader evidence: the readers are `known.rs`, `sentinel_udm.threats`,
           `check_ocsf_profile.py` and their tests, all changed in the same commit. No consumer
           outside the repository reads the catalogue.
       - **Overlap with plan 0006 step C.** Plan 0006 flips `rust_normaliser` on catalogue entries
         when a source becomes supported ("The known-threat catalogue" in its step C section).
         For the five entries leaving in P2, those flips are moot. Whichever lands second drops or
         skips them, on the same branch before merge.
       - Before a stub goes, its unit-test vectors (for example `service_images` in `known.rs`) run
         through the JSON rule as fixture events with the same outcomes. The P2 proving test is
         `crates/sentinel-fingerprint/tests/stub_parity.rs`.
    3. **P10:** each of the seven remaining stubs (sources without a Rust normaliser) becomes a JSON
       rule under its ID, and its entry is deleted. When the catalogue is empty, the catalogue, its
       schema, `known.rs`, `sentinel_udm.threats` and the catalogue check in
       `scripts/check_ocsf_profile.py` are deleted. Stubs whose logic exceeds the operator set (the
       `COPY ... PROGRAM` lexer) need a regex or a new operator; P10 decides which.
  - **Consumers.** `sentinel_udm.threats.KnownThreat(finding_id)` raises on an unknown ID. Today
    only its own tests call it. Consumers must read the finding itself (`finding_info.analytic`,
    `attacks`, title), never resolve library IDs through the catalogue.
  - **Where the dropped stub's coverage goes.** The stub covered two things:
    - fileless service lateral movement: `sc \\host create` with a `cmd` or `powershell` binPath, so
      no ADMIN$ copy and no PsExec sequence;
    - local T1543.003 from temp, AppData or Public paths.

    Both move to the JSON rule `fp-pers-suspicious-service-install`:
    - class `windows_service_activity`, activity `create`;
    - predicates on `win_service.cmd_line`: shell and script hosts per token, UNC or admin-share
      images, user-writable paths;
    - floor `high`, not `step_only`;
    - `attack` as in the catalogue (T1543.003 under TA0003 and TA0004, T1569.002 under TA0002;
      re-checked with `/attack-lookup`).

    Its coverage needs:
    - true positives for the remote fileless case and the local temp-path case;
    - the stub's known false positives as true negatives and look-alikes (`svchost.exe -k`, Program
      Files agents, a `backup$` share argument);
    - evasions from the stub's audit history (8.3 names, `/` paths, wrappers).

    On a tier0 host, the §4.6 tier0 raise makes the fileless case Critical without a sequence. A
    "network logon then suspicious service" sequence is a later detection-engineer option, not
    required here.
- **Lead follow-up (not part of any maker phase):** amend `.agents/rules/detection-engineering.md`
  line "YAML under `fingerprints/`" to "JSON under `fingerprints/rules/`". The same YAML wording also
  appears in:
  - `.claude/agents/detection-engineer.md`;
  - `.claude/skills/new-fingerprint/SKILL.md`;
  - `docs/agentic-dev-team.md`.

**Evaluator:**
- **Workers:** for each event, atomic and behavioural rules (`step_only` included) run against the
  compiled set, which is shared `Arc`, read-only, with per-worker scratch buffers.
  - The output is `Signal { event, entities, hits: SmallVec<[RuleHit; 4]>, findings, meta }`.
  - Findings for non-`step_only` hits are built in the worker with `ids::finding_id`:
    - `time` = the event time;
    - `severity_id` = the floor;
    - `confidence_score`;
    - `finding_info.analytic` = {uid: id, name: id, version};
    - `attacks` from the rule;
    - `related_events` = [event].
  - Events with no hit are not forwarded. They are acked in their epoch.
- **Stateful thread: the sequence engine.**
  - State per (sequence rule, `by` entity) is a time-sorted buffer of step matches, sub-keyed by the
    step's join values (D2).
    - Each (step, join tuple) keeps at most `sequence.max_per_step` (8) matches, so a flood of one
      step kind cannot evict another.
    - Each (key, step) keeps at most `sequence.max_join_tuples` (64) tuples, evicting the oldest
      first.
    - Why: on a domain controller, a burst of unrelated sessions' NTLM logons must not push the
      attacker's step-0 match out before step 1 arrives (AML.T0046 chaff).
    - **The guarantee is bounded** (detection-auditor F-b).
      - A chain completes as long as, on its partition key and within the window, the other join
        tuples for a step stay at or below `max_join_tuples`.
      - Past that, oldest-first eviction can drop the attacker's tuple. Each eviction is counted in
        `sentinel_state_evictions_total{structure="sequence_join_tuples"}`.
      - Every incident that later has a member on that partition key, within the window, gets the
        triage reason "sequence state evicted under pressure".
      - Unbounded chaff can defeat completion. It cannot make the loss silent.
    - **Sizing the default.** 64 is a placeholder. P3 sets it from the bench
      `crates/sentinel-fingerprint/benches/sequence_dc_rate.rs`, which drives a domain-controller
      rate of NTLM network logons (distinct sessions per 15 min).
      - The rate comes from a source the lead names, because no repo data gives it; see open
        question 21.
      - The default is at least the measured rate's 99th percentile per 15-minute window, with
        headroom. The bench's memory figure must stay within the §4.4 memory bounds.
  - When a match is inserted, out of order included, the engine searches for the earliest complete
    match within the window whose join variables agree, using lexicographic earliest by (time, uid).
    - A match emits a sequence finding over all its step events, with a deterministic ID.
    - `related_events` are in step order, each with the `attacks` bound to its step (D1).
  - Entries older than `watermark − window` expire.
  - Keys per rule are capped by `sequence.max_keys` (1M). Eviction removes the key with the oldest
    last-seen time first. Every eviction is counted, and any incident later built on that key gets
    the reason "sequence state evicted under pressure" (AML.T0046: chaff must not silently erase
    state).
  - The engine also has a read-only `dry_run` used by the Critical bypass. It clones only the touched
    keys and never mutates state.

**Memory bounds** (each has a test that inserts 10M distinct keys and asserts the cap; performance.md):

| Structure | Default cap | Eviction |
|---|---|---|
| sequence keys per rule | 1M | oldest last-seen |
| join tuples per key per step | 64 (placeholder; P3 sets it from `sequence_dc_rate`) | oldest; counted, reason added |
| step matches per join tuple per step | 8 | oldest |
| step matches per rule, all keys | `sequence.max_entries` 4M | oldest; counted, reason added |
| reorder buffer | 100k signals | early release |
| pending provisional records | 1024 | none; new candidates take the normal path |
| open incidents | 100k | below Medium and quiescent first; never an unpublished Medium-or-higher incident |
| members per incident | until `bundle.max_bytes` | rollover |
| entity → incidents index | bounded with incidents | with incidents |
| intel snapshot | 10M indicators | refuses larger reloads |

#### 4.5 Correlation (`sentinel-correlate::correlator`, stateful thread, pure)
- **Input:** findings in reorder-buffer order.
- **Partitions:** state is partitioned by `origin`, so no incident mixes origins (integrity
  `origin_mismatch`).
- **Join rule:** a finding joins an open incident when two conditions hold:
  - they share at least one **pivot entity**: types host, user, process, ip, service or file (hash),
    excluding **hub** entities (see below);
  - the finding's time is within `correlation.window` (default 1 h) of the incident's nearest member
    time.
- **Hub entities:** an entity joined to more than `correlation.hub_degree` (64) open incidents, or
  listed in the inventory as infrastructure, stays a member but stops being a join key. Hub-ness is
  recorded as a reason when it prevented a join. It is decided on counts of incidents, never on
  content.
- **Open:** a finding that joins nothing opens an incident. Its seed is that finding, and its ID is
  `incident_id(seed)`.
  - Every finding opens or joins an incident, including low ones. Incidents below Medium are kept but
    never published.
  - This is how a low step that precedes a high step stays in the chain (detection-engineering.md:
    nothing left behind).
- **Merge:** a finding that joins several incidents merges them. The survivor has the minimum
  (seed time, seed ID). The absorbed incident is published one last time with `verdict_id` 10
  (Duplicate), `correlation_uid` = the survivor, its own members, and its severity (ADR 0009 §8).
- **Grow:** adding a finding adds its events, and the entities and indicators they reference. The
  incident is marked dirty.
- **Dry run (Critical bypass):** `dry_run(&self, signals) -> Option<IncidentParts>` takes the
  candidate and the buffered signals at or before its time. It copies only the incidents those
  signals touch, applies them to the copy, scores the result, and returns it. `&self` makes "never
  mutates state" a compile-time fact.
- **Seal:** an incident is sealed when any of these happens:
  - no member arrives within `incident.idle_timeout` (1 h event time);
  - its age passes `incident.max_lifetime` (24 h);
  - the next member would push it over `bundle.max_bytes`. The size is estimated from cached
    serialised member lengths. A sealed oversize incident gets a successor that carries
    `correlation_uid` = the root and no verdict.

  A sealed incident leaves state after its last publish is confirmed. Its status stays New (1).
  Sealing is not closing: closing needs two keys (ADR 0008, plan 0004 item 5).
- **Determinism:** all maps iterated for output are `BTreeMap`s or are sorted before output. No
  `HashMap` iteration order leaks into bundles.

#### 4.6 Scoring and triage (`sentinel-core::score`, pure)
`score(evidence: &Evidence, previous: Option<SentinelSeverityId>, s1: Option<&S1Output>) -> Scored { severity, confidence, reasons: NonEmpty<NonEmptyString> }`

- **Evidence** is a *set*: member findings (floor, confidence, layer, techniques, tactics), entity
  criticality, osint hits and sequence hits. The score is a function of the set, never of arrival
  order. That is what lets the dry run and the in-order run agree.
- **Structure, which is fixed here:**
  - severity = max(floors) raised by a bounded number of steps, capped at Critical;
  - each raise is a **monotone predicate**: adding evidence can only make it true;
  - candidate raises (the numbers belong to `detection-engineer`, tuned with eval diffs):
    - a tier0 entity with base ≥ Medium;
    - kill-chain progression across ≥ 3 distinct tactics in ATT&CK order;
    - intel corroboration with base ≥ Medium;
  - **"Base" is the maximum member floor before any raise** (detection-auditor DA-R3).
    - Every raise condition that says "base ≥ X" tests that value, never the running severity.
    - So raises do not cascade: one raise never makes another's condition true.
    - The result is base + the sum of the raises whose conditions hold, capped at Critical. It is
      the same in any evaluation order.
    - It stays monotone: more members can only raise the base and make more conditions true.
  - **No finding's own evidence raises it; asset criticality may** (2026-12-04, with the lead
    decision in §4.4; wording per detection-auditor F-h):
    - "A completed sequence" is no longer a raise. The sequence's own floor already counts it, and
      as a raise it would lift a sequence above its own floor with no other evidence. That would undo
      the lead decision.
    - Intel corroboration needs an indicator hit **and** a member finding with floor ≥ Medium from a
      non-atomic rule. Otherwise one atomic IP match would raise itself to Critical.
    - Progression needs three findings (next bullet).
    - The tier0 raise is the exception, by design. It is context about the asset, not more of the
      finding's own evidence, so one High finding on a tier0 host may be raised by it (ADR 0008:
      asset criticality).
  - **Progression is over occurrences, from three distinct findings on three distinct events**
    (detection-auditor F-a).
    - The predicate holds when there are member (event time, tactic) pairs t1 ≤ t2 ≤ t3 such that:
      - the three tactics are distinct and in increasing ATT&CK order;
      - the pairs come from **three distinct findings**;
      - the pairs lie on **three distinct events**.
    - The pairs come from each finding's bound events (D1).
    - Why distinct findings and events:
      - `fp-pers-suspicious-service-install` maps one 7045 event to TA0002, TA0003 and TA0004, which
        would otherwise raise itself.
      - A sequence whose step bindings climb the matrix would raise itself the same way.
    - The reference still holds: the PowerShell finding on E1 (TA0002), the LSASS dump finding on E3
      (TA0006), and the admin-share or sequence finding on E6 (TA0008).
    - Computed this way, adding evidence only adds candidate triples, so the predicate is monotone.
    - Computed on the chain's `first_seen`, an earlier finding for a technique would move its
      `first_seen` and could make the predicate false.
  - **The reference incident (lead decisions, DA-R2).** The arithmetic, with OCSF severity IDs
    (Medium 3, High 4, Critical 5):

    | Term | Value | From |
    |---|---|---|
    | base = max member floor | High (4) | `fp-cred-lsass-dump-command` (E3), `fp-cred-lsass-memory-access` (E4) and `fp-c2-indicator-ip` (E2) are `high`. The sequence (`medium`), the admin-share rule (`medium`) and the PowerShell rule (`medium`) are below it. |
    | progression | holds, ≥ 1 step | three distinct findings on three distinct events: PowerShell on E1 (TA0002), LSASS dump on E3 (TA0006), admin share or sequence on E6 (TA0008) |
    | intel corroboration | holds, ≥ 1 step | the C2 indicator hit on E2, and non-atomic members with floor ≥ Medium (the LSASS rules). Base High ≥ Medium. |
    | tier0 | does not hold in the harness | no inventory input (§8.2, open question 11) |
    | result | min(Critical, 4 + 1 + 1) = Critical (5) | either raise alone is enough |

    - So the requirement on the raise sizes is that each of progression and intel corroboration is
      at least one step.
    - The sequence's floor does not take part: dropping it from `high` to `medium` leaves the base
      at High.
    - The §8.2 harness feeds no inventory (two inputs only). Until open question 11 is settled, the
      reference reaches Critical from progression and intel corroboration alone, as shown.
    - P5's Critical-recall gate proves it.
    - If an inventory becomes a third harness input, it comes from the simulator's organisation
      model, never from a scenario's `entities.ndjson`.
  - statistical-layer raises are capped at High;
  - no averages anywhere, because they are not monotone. Confidence is the max of the finding
    confidences.
- **Floors:**
  - result ≥ every member finding's severity (integrity `severity_below_member`);
  - result ≥ `previous` (the last published severity, provisional revisions included, kept in state
    and in the signal log);
  - a Critical floor stays Critical.
- **Reasons:**
  - the first reason always names the highest floor: "fingerprint `<id>`@`<v>` floor `<sev>`".
    Ties are broken by fingerprint ID;
  - each raise appends one reason;
  - each fail-open event (§5) appends one reason;
  - reasons reuse the IDs and vocabulary of §4.8.
- **S1 hook (interface only; ONNX is plan 0004 item 9):**
  ```rust
  pub trait CandidateScorer: Send {
      fn score(&mut self, features: &CandidateFeatures) -> Result<S1Output, S1Error>;
  }
  pub struct S1Output { pub p_malicious: f32, pub band: Band, pub model_id: ModelId, pub model_sha256: [u8; 32] }
  pub struct NoS1; // default: returns Err(S1Error::Disabled), which adds no reason
  ```
  - `CandidateFeatures` holds S0 features only: rule IDs, counts, criticality, chain length and
    tactic set. It never holds content, which keeps Rust as the single feature extractor
    (plan 0004 risks).
  - In v1, S1 may only *add* a reason and raise. Lowering is plan 0004 item 5's two-key rule, and
    the `Decision` type there makes a one-key `Close` unrepresentable.
  - An S1 error records the reason "S1 unavailable (<kind>)" and keeps the S0 severity.
  - S1 does not run in the dry run, so the bypass decision is S0-only and deterministic.

#### 4.7 Bundle building (`sentinel-core::udm::build`, pure)
`build(parts: IncidentParts) -> Built { bundle: IncidentBundle, violations: Vec<IntegrityViolation> }`

- `events` are the member events, deduplicated and sorted by (time, uid).
- `findings` are sorted by (time, uid).
- `entities` are **derived**: exactly the entities resolved from member events' observables.
- `indicators` are **derived**: exactly those cited by member findings' `osint`.
- `chain`: one step per technique (sub-technique if present). The step's `finding_refs` are the
  findings that cite the technique. (D1, decided 2026-12-04.)
  - **Bound events.** A finding's events bound to technique T are those of its `related_events`
    whose `attacks` contain T. When none of its related events carries `attacks` (atomic and
    behavioural findings), all of its related events are bound to every technique it cites.
  - `first_seen` and `last_seen` are the earliest and latest times of T's bound events, across all
    citing findings.
  - **Sort key:** (`first_seen`, step rank, technique ID). Step rank is the smallest `step` index
    among sequence bindings of T whose event time equals `first_seen`, and 0 when there is none.
    - So steps of one sequence that share a timestamp (second-resolution sources do this) keep the
      rule's order, and the order stays a total, deterministic function of the member set.
    - The technique-ID tie-break alone ordered T1021.002 before T1078.002. That broke `in_order`
      and contradicted the golden example.
  - **Reference result.**

    | Technique | Bound event | Time (2026-11-20) |
    |---|---|---|
    | T1059.001 | E1 | 09:12:03 |
    | T1071.001 | E2 | 09:12:05 |
    | T1003.001 | E3 | 09:20:41 |
    | T1078.002 | E5 | 09:34:10 |
    | T1021.002 | E6 | 09:34:12 |
    | T1569.002 | E7 | 09:34:15 |

    That is the expected `ordered` technique list exactly. Extra techniques from the P0 library,
    such as T1027.010 on E1, are allowed by `in_order`'s subsequence test.
  - **Known limit.** The chain is event-time order. A sequence matched within
    `sequence.skew_tolerance` (steps up to 1 s out of order) shows its steps in event-time order, not
    rule order. A scenario that plants clock skew states its `ordered` techniques in event-time
    order.
  - **The golden example agrees (P0b).** In `scripts/synthetic/reference_scenario.py`:
    - F4's `related_events` each gain `attacks` for their step;
    - `step()` (lines 1237-1248) takes first and last seen from the bound events, not from all of
      F4's events.
    - So the chain at lines 1358-1365 keeps its order, and T1078.002, T1021.002 and T1569.002 get
      09:34:10, 09:34:12 and 09:34:15 instead of all 09:34:10.

    The same change aligns the golden with the decisions:
    - F4's severity goes from 5 to 4 (lead decision);
    - the golden findings use the library's IDs and one finding per rule hit. That splits F3 into
      `fp-cred-lsass-dump-command` on E3 and `fp-cred-lsass-memory-access` on E4, and adds
      `fp-lat-admin-share-access` on E6;
    - the triage reasons (lines 1260-1264) and the title take the §4.6 and §4.8 form, with no
      hostnames or IPs.

    The expected incidents in the ground truth are unchanged. The `synthetic repro` gate and
    contract-guardian check the regenerated examples.
  - **Phases.**
    - P0b: the golden, the rule schema and the rule.
    - P2: the loader parses and checks `step`.
    - P3: the sequence engine writes `related_events[].attacks`.
    - P4: `build` applies this bullet.
    - P5: `in_order` passes in the end-to-end run.
- `incident` (OCSF 2005):
  - `finding_info_list` = the member findings' `finding_info`;
  - `start_time` and `end_time` from the events;
  - `severity_id`, `confidence_score`, `status_id` = 1, `activity_id` = 1;
  - `desc` = the reasons as a markdown list;
  - `metadata.uid` = incident ID;
  - `correlation_uid` and `verdict_id` 10 only when it is absorbed or superseded; `correlation_uid`
    alone for a rollover successor;
  - `metadata.labels` = `origin:<origin>`.
- `tlp` = `TLP:AMBER`. `producer` = {component `sentinel-correlate`, version = crate version}.
  `title` comes from the highest-floor fingerprint title and the count of hosts (§4.8).
- `check_integrity` runs on the result. If there are violations, the bundle is **still returned and
  forwarded** with one reason per code, and severity is unchanged (plan 0002: fail open for
  visibility). Violations are counted by code.
- Property test P4-b: for random member sets, `build` produces zero violations. This proves closure
  by construction.

#### 4.8 No content in derived text
Titles and triage reasons are built only from:
- fingerprint IDs and titles (trusted, reviewed);
- technique and tactic IDs and names from the rule;
- severity and criticality words;
- counts;
- member IDs (`evt--`, `ent--`, `fnd--`, `inc--`).

They never contain event values: no hostnames, command lines or IPs. The OpenCTI mapper resolves
IDs to observables. This repeats the plan 0002 rule for integrity `detail`, because reasons reach
OpenCTI.

### 5. Failure posture

#### 5.1 Dead-letter kinds (`sentinel-pipeline::DeadLetterKind`, wrapping `sentinel_normalise::DeadLetterKind`)
| Kind | Cause | Replayable |
|---|---|---|
| `unsupported` | no normaliser for the source type or record kind | yes, once a normaliser exists |
| `unsupported_version` | `x-udm-version` absent or not `2` | yes, once a reader exists |
| `malformed` | envelope, data, field, UTF-8, content-type or routing-key mismatch | no (inspect) |
| `oversized` | over `max_record_bytes` (default 4 MiB) | no |
| `poison` | a suspect record (last delivery) failed in isolation | inspect |
| `internal_error` | a caught panic in normalise or S0 for this record | yes, after a fix |
| `unpublishable` | the sink refused the original dead letter permanently; this reduced one keeps the original kind in its reason, stage and body | inspect |

The reason text comes from typed errors whose `Display` names kinds, field paths, sizes and IDs.
A test feeds records carrying a marker string in every field and asserts that the marker never
appears in any reason, log line, metric label or `Debug` output.

#### 5.2 Fail open, never silent
| Failure | Result |
|---|---|
| Normaliser or S0 panic on a record | `catch_unwind` per record (release keeps `panic = "unwind"`). The record is dead-lettered as `internal_error`. Findings already produced for it continue, with the reason "S0 fault after <n> rules". |
| S1 error or timeout | S0 severity, plus a reason |
| Sequence or correlator panic on a signal | `catch_unwind` per signal. Mutations are compute-then-apply, so state stays consistent. The signal's own findings are published as a standalone incident at rule severity with the reason "correlation fault". |
| Dry-run panic (Critical bypass) | Caught. No provisional publish. The signal takes the normal in-order path, and the fault is counted (`sentinel_fail_open_total{stage="bypass"}`). |
| Integrity violations | Forwarded at the computed severity, with one reason per code |
| Bundle over the size cap | Rollover (§4.5), never truncation |
| Unroutable publish (`mandatory` return), nack or confirm timeout | Retry with backoff, forever. Back-pressure builds; `/readyz` fails after `readiness.max_publish_failing` (30 s). Nothing is acked. |
| Broker connection lost | Reconnect with backoff. Unacked deliveries are redelivered by the broker and upsert. |
| Signal log write or `fsync` fails (disk full) | No commit, so no ack. Back-pressure; not ready; error log. Never ack without a durable log. |
| OpenSearch error or PIT expiry | Retry with backoff. Reopen the PIT from the committed checkpoint. Auth (4xx) errors: not ready, slow retry. |
| Intel or inventory reload fails | Keep the previous snapshot; metric; warning |
| A state cap is reached | Evict per §4.4. Never evict an unpublished incident at Medium or higher before its publish is confirmed (it is force-published first). Reason added and metric counted. |
| Crash | Restart, replay the signal log, AMQP redelivers or OpenSearch resumes. The output upserts. |
| Shutdown deadline exceeded | Exit without acking the open epoch. It is redelivered. |

#### 5.3 Poison messages
- A record whose `x-delivery-count` reaches `DELIVERY_LIMIT − 1` is **suspect**. The source closes
  the current epoch before it, processes it alone in its own epoch, and commits immediately after.
  - If it fails (a caught panic), it is dead-lettered as `poison` with the reason.
  - If it succeeds, it continues normally.
- Isolation stops a single poison record from pushing a whole epoch of innocent records toward the
  broker's delivery limit through repeated crashes.

#### 5.4 Retries and timeouts
- Every network `.await` is wrapped in `tokio::time::timeout`:

  | Operation | Timeout |
  |---|---|
  | connect | 10 s |
  | topology declare | 10 s |
  | publish confirm | 10 s |
  | OpenSearch request | 30 s (config) |
  | PIT open and close | 10 s |

- Backoff is exponential with full jitter: base 100 ms, cap 30 s, reset on success.
- Jitter comes from `std::collections::hash_map::RandomState` hashing the attempt number, so no RNG
  crate is needed.
- Retries are infinite for publish and commit (never drop). Startup connects give up after
  `startup.max_wait` and exit non-zero, so the orchestrator restarts.

### 6. Runtime

#### 6.1 Async runtime
- `tokio` multi-thread for I/O tasks: source, commit controller, sinks, HTTP and signals.
- Dedicated `std::thread`s for the CPU work: W workers and one stateful thread.
- Shutdown is a `tokio::sync::watch` channel, so `tokio-util` is not needed.

#### 6.2 Configuration
- **File:** `sentineld --config <path>`, a **JSON** file parsed with `serde_json` into
  `#[serde(deny_unknown_fields)]` structs. An unknown key is a startup error. An example ships as
  `crates/sentineld/sentineld.example.json`.
- **Sections:** `source`, `batch`, `commit`, `reorder`, `bypass`, `sequence`, `correlation`,
  `incident`, `bundle`, `wal`, `intel`, `inventory`, `fingerprints`, `http`, `readiness`,
  `shutdown`, `opensearch`.
- **The `opensearch` section** holds what `siem/config/opensearch.yaml` holds today: `indices` mapped
  to source types, paging, `cursor_field`, `settle_lag`, the checkpoint path and the channel capacity.
  `sentineld` never reads that YAML file. It was retired in phase L (2026-12-04); its values are
  P9's starting defaults: page size 2000, PIT keep-alive 2 min, checkpoint file
  `siem/processed/checkpoints.json`, channel capacity 10 000, TLS verification on, request timeout
  30 s, and the `logs-sysmon-*` and `logs-windows-security-*` index patterns. Its sort
  (`@timestamp`, `_shard_doc`) is replaced by the ingest-time cursor above.
  `siem/config/sources.yaml` stays documentation; the Rust registry is the authority for normalisers.
- **Environment** holds endpoints and secrets only. The names match the connector's settings:

  | Group | Variables |
  |---|---|
  | RabbitMQ | `RABBITMQ_HOST`, `RABBITMQ_PORT`, `RABBITMQ_USERNAME`, `RABBITMQ_PASSWORD`, `RABBITMQ_USE_TLS` (default true), `RABBITMQ_CA_CERT` (optional path) |
  | OpenSearch | `OPENSEARCH_URL`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD`, `OPENSEARCH_CA_CERT`, `OPENSEARCH_TLS_VERIFY` (default true) |
  | Dev and logging | `SENTINEL_DEV_INSECURE_TLS` (default false), `SENTINEL_LOG` (filter) |

- **Secrets:**
  - They are held in a `Secret(String)` newtype with a hand-written `Debug` that prints
    `<redacted>`, no `Display`, and no `Serialize`.
  - They are read once and never put in a URL that is logged. `lapin` URIs are built in memory, and
    errors are reported with host and port only.
  - They are never read from the config file. A secret-looking key in the file is a config error.
- **TLS policy (same as the connector):**
  - `amqps` and `https` are required.
  - Plain AMQP, plain HTTP or `OPENSEARCH_TLS_VERIFY=false` are each refused unless
    `SENTINEL_DEV_INSECURE_TLS=true`. Even then, the service logs a startup warning.
  - Certificate verification on AMQP is never disabled.
- `sentineld check-config` validates everything and prints the effective configuration with secrets
  redacted.

#### 6.3 Graceful shutdown (SIGTERM or SIGINT)
1. Readiness goes false.
2. The source stops: AMQP `basic.cancel`; OpenSearch stops paging.
3. In-flight batches drain through the workers and the stateful thread. The reorder buffer is *not*
   flushed: its signals are in the log and replay on start.
4. The final epoch commits (log `fsync`, publishes and confirms, ack or checkpoint, prune).
5. Close the PIT, the channels and the connection, then exit 0.

The deadline is `shutdown.deadline` (20 s; the compose `stop_grace_period` must exceed it). Past the
deadline, the service exits 1 without acking. End of stream on finite sources (`replay`, tests)
*does* flush: the watermark goes to +∞, everything is published, and then the service exits.

#### 6.4 Health and readiness (`http.bind`, pipeline network only)
- `/healthz`: 200 if the runtime ticks and the stateful thread's heartbeat is less than 5 s old.
- `/readyz`: 200 only if all of these hold:
  - rules are loaded;
  - signal log recovery is done;
  - the source is connected;
  - the sink is connected and in confirm mode;
  - no sender has been blocked longer than `readiness.max_blocked`;
  - publishing has not been failing longer than `readiness.max_publish_failing`.
- `/metrics`: Prometheus text.
- GET only. Requests over 8 KiB are refused. There is no other route.

#### 6.5 Logging
- `tracing` with structured fields, formatted as JSON by `tracing-subscriber`.
- Only IDs are logged: `log_id`, `event_id`, `finding_id`, `incident_id`, `epoch`, `kind`,
  `source_type` (validated). No event content at any level, including `debug` and `trace`.
- `RawRecordRef`'s `Debug` already hides content, and new types follow the same rule. The marker
  test in §5.1 covers logs, with a capturing subscriber.

#### 6.6 Metrics (`prometheus-client`)
Labels come only from bounded enums or validated registries. A `source_type` not in the registry is
recorded as `unknown`.

| Metric | Type | Labels |
|---|---|---|
| `sentinel_records_total` | counter | `source`, `source_type`, `outcome` (`signal`, `no_hit`, `dead_letter`) |
| `sentinel_stage_seconds` | histogram (per batch) | `stage` (`decode`, `normalise`, `s0`, `sequence`, `correlate`, `score`, `build`, `publish`, `commit`) |
| `sentinel_event_s0_seconds` | histogram, sampled 1/1024 events | none |
| `sentinel_batch_records` | histogram | `stage` |
| `sentinel_dead_letters_total` | counter | `kind` |
| `sentinel_channel_depth` | gauge | `channel` |
| `sentinel_channel_blocked_seconds_total` | counter | `channel` |
| `sentinel_findings_total` | counter | `layer` |
| `sentinel_incidents_published_total` | counter | `severity` |
| `sentinel_bypass_total` | counter | `outcome` (`published`, `same_id`, `superseded`, `capped`) |
| `sentinel_critical_publish_seconds` | histogram | none (arrival of the Critical signal → confirmed publish) |
| `sentinel_publish_retries_total` | counter | none |
| `sentinel_late_events_total`, `sentinel_reorder_overflow_total` | counter | none |
| `sentinel_state_entries` | gauge | `structure` |
| `sentinel_state_evictions_total` | counter | `structure` |
| `sentinel_fail_open_total` | counter | `stage`, `cause` |
| `sentinel_integrity_violations_total` | counter | `code` |
| `sentinel_wal_bytes` | gauge | none |
| `sentinel_commit_seconds` | histogram | none |
| `sentinel_source_lag_seconds` | gauge | `source` (now − last committed cursor or event time) |
| `sentinel_redelivered_total` | counter | none |
| `sentinel_sequence_join_field_absent_total` | counter | `rule` (loaded IDs), `step` (index) (§4.4 D2, F-c) |
| `sentinel_indicator_origin_missing_total` | counter | none (§4.4 D3, F-d) |
| `sentinel_indicator_excluded_total` | counter | `reason` (`revoked`, `benign`, `pattern`) (§4.4 D3) |
| `sentinel_indicator_unmatched_by_filters_total` | counter | `rule` (loaded IDs), `filter` (`min_confidence`, `kill_chain_phases`) (§4.4 D3, F-d) |

### 7. Performance budgets and how they are proved
The budgets come from ADR 0008 and `performance.md`. They change there, not here.

| Budget | Measured by | Input |
|---|---|---|
| S0 p99 ≤ 50 µs per event (decode, size check, normalise, entities, atomic, behavioural) | `crates/sentinel-pipeline/benches/s0_latency.rs` (`harness = false`): per-event `Instant` samples into a pre-sized `Vec`, reporting p50, p99 and p99.9. Criterion reports means, not p99. | reference raw records, the adversarial set, a 1 MB command line, 1M indicators loaded |
| ≥ 100k events/s sustained per core class | `benches/throughput.rs`: `MemorySource` → full pipeline → `MemorySink`, W = 1 and W = n | a 1M-record mix: 99% no-hit, 1% signals |
| Regression ≤ 10% | criterion benches per crate (§8.3) | the same inputs |
| Sequence, correlation and dry run per signal | criterion in `sentinel-fingerprint` and `sentinel-correlate`, recorded as a baseline (no ADR budget yet) | 100k open incidents, 1M sequence keys |
| Atomic ≤ 2 µs/event at 1M indicators (plan 0004 item 2) | criterion in `sentinel-fingerprint` | 1M indicators |
| Memory caps | 10M-key tests per structure (§4.4) | synthetic keys |

Time to detect (event time to confirmed publish) and Critical publish latency are reported by the
end-to-end test and tracked (plan 0003 §3a). They are not gated until the runtime is stable.

### 8. Testing

#### 8.1 Unit and property tests, per stage
- `classify`: every header and size case.
- `decode`: the marker test.
- Accessor table: every (class, path) round trip. The exhaustiveness test fails when a class has no
  table.
- Loader:
  - every invalid-rule class is a load error:
    - an unknown key (`deny_unknown_fields`), `indicator_types` included;
    - an unknown field, or an operator/type mismatch;
    - an unknown `ref`, or a cycle;
    - a critical statistical rule, a duplicate ID, or a bad technique;
    - a sequence `attack` entry without `step`, or with `step` out of range;
    - `step` in a non-sequence rule, or a sequence step bound to no technique;
    - `by` not an `EntityType`, or a step `key` that its class does not emit with that type;
    - a `join` name bound by only one step, or join paths of different types;
    - a missing `step_only`;
    - a malformed `notes`;
  - every rule in `fingerprints/rules` validates against `fingerprints/rule.schema.json` *and*
    loads;
  - property test: a random valid rule round-trips through `load → canonical JSON → load`;
  - `tests/lock.rs` (D4): Rust recomputes every `fingerprints/fingerprints.lock` line, and agrees
    with Python on `scripts/fingerprints/testdata/canonical_vectors.json`, rejected cases included;
  - the `notes` marker test (D5);
  - `tests/coverage.rs` (D6): normalise each scenario's `raw.ndjson` and check the outcomes:
    - every `true_positive` and `evasion: match` event of a behavioural or atomic rule hits;
    - no `true_negative`, `look_alike` or `evasion: miss` event hits.

    It uses the reference indicators as intel and never reads `scenario.json`.
  - `tests/stub_parity.rs` (D7): each deleted stub's unit-test vectors give the same outcome through
    the JSON rule of the same ID.
- Atomic matcher (D3):
  - an expired, not-yet-valid, revoked, `benign`, below-`min_confidence`, wrong-phase or
    other-origin indicator never matches;
  - an indicator with no `origin:` label never matches, and increments
    `sentinel_indicator_origin_missing_total` (F-d);
  - `revoked` values `"true"`, `1` and `null` all exclude, with `reason="revoked"`; absent and
    `false` do not (M2);
  - an indicator with no phases, against a phase-filtered rule, increments
    `sentinel_indicator_unmatched_by_filters_total` (F-d);
  - the STIX-type table is pinned, and an unlisted type is a load error (L5);
  - the reference C2 indicator matches E2 with `osint[].uid` set, and `confidence_score` follows
    the D3 rule.
- `unmapped` paths (L3): `unmapped.winlog.event_data.TargetLogonId` loads and reads the flat key.
  `unmapped.a..b`, `unmapped.a~2b` and `unmapped.` are load errors in the loader and in the gate.
- Behavioural: truth tables per operator. Property test: Unicode case folding agrees with a
  reference implementation.
- Sequence (P3):
  - `a`: the reference chain is found;
  - `b`: any permutation of arrivals within the window finds the same match;
  - `c`: a split across keys is not matched;
  - `d`: a slow chain outside the window is not matched;
  - `e`: caps hold at 10M keys, with eviction counted;
  - `f` (D2): three step events on one host from different logon sessions are not matched. The
    reference chain, with joined sessions, is matched;
  - `g` (D2, F-c): a step event whose join field is absent cannot fill the step, and
    `sentinel_sequence_join_field_absent_total{rule, step}` goes up by exactly one per such hit;
  - `h` (D2, F-b), the bounded guarantee:
    - with up to `max_join_tuples − 1` unrelated sessions' step-0 matches on the key within the
      window, the real chain completes;
    - with more, if the real tuple is evicted, the eviction is counted, and every incident with a
      member on that key within the window carries the reason "sequence state evicted under
      pressure";
    - what eviction loses, stated exactly (DA-Low):
      - a step hit from a rule that is not `step_only` already made its own finding, so its event
        stays a member of its incident;
      - an evicted step hit from a `step_only` rule never becomes a member, because only the
        sequence finding would have carried it, and that finding is not emitted;
      - that loss is never silent: it is counted, and the incidents on that key carry the reason;
  - `i` (D1, F-i): the sequence finding's `related_events` are in step order, each with exactly the
    `attacks` bound to its step, and `finding_info.attacks` is their union. Within one match, one
    event never fills two steps. A second PsExec in the same session gives a second sequence
    finding.
- Correlator (P4):
  - `a`: incidents are invariant under arrival permutations within L;
  - `b`: `build` gives zero integrity violations for random member sets;
  - `c`: final output is byte-identical for permutations within L;
  - `d`: merge picks the earliest seed and marks the absorbed incident Duplicate;
  - `e`: hub entities never join;
  - `f`: origins never mix;
  - `g`: rollover keeps every member across the successor bundles;
  - `i` (D1): the reference parts build a chain whose technique order contains the expected
    `ordered` list as a subsequence, with the §4.7 times. With all sequence step events at the same
    millisecond, the chain keeps step order. Golden: the built bundle's chain equals the regenerated
    example's chain;
  - `j` (§4.6, F-a):
    - the progression predicate is monotone when an earlier finding moves a technique's
      `first_seen`;
    - no finding's own evidence raises it:
      - a lone sequence stays at its floor (`medium` for the PsExec sequence);
      - a lone atomic hit stays at its floor;
      - a lone `fp-pers-suspicious-service-install` finding (three tactics on one 7045) is not
        raised by progression;
      - a lone sequence whose step bindings climb three tactics is not raised by progression;
    - the reference (E1, E3, E6 from three findings) is raised;
    - on a tier0 host, a lone High finding is raised by the tier0 raise, which is allowed;
    - no cascade (DA-R3): with base Low, a progression raise to Medium does not make a "base ≥
      Medium" raise hold;
    - the reference arithmetic of §4.6 gives exactly Critical, with tier0 absent;
  - `k` (D1, contract-guardian L2): in every built bundle, each finding's `finding_info.attacks`
    equals the union of its `related_events[].attacks` when any are present. Every atomic and
    behavioural finding has `related_events[].attacks` absent.
- **Critical bypass (P4-h, the test that proves ADR 0009 §4).** One property test over random
  signal streams with at least one Critical, each run twice: once with `bypass` on and once off.
  1. **Early.** With bypass on, the first publish of an incident containing the Critical finding
     happens while the watermark is still below that finding's time. `MemorySink` records publishes,
     and the driver exposes the watermark at each publish.
  2. **Same final bundles.** The latest revision of every incident without a Duplicate verdict is
     byte-identical between the two runs.
  3. **Monotone.** Every revision's severity is ≥ the previous revision's for the same ID.
     Provisional revisions are Critical.
  4. **Superseded case.** A fixed case delivers an earlier joining finding after the Critical, within
     L. The provisional incident is republished with `verdict_id` 10 and `correlation_uid` = the
     final ID. Its members are a subset of the final incident's, and condition 2 still holds.
  5. **No state change.** The dry run cannot mutate state (`&self`); a mutation test of the overlay
     confirms that condition 2 catches a leak.
- Score: property test over evidence sets E ⊆ E′ ⇒ `score(E) ≤ score(E′)`. Score ≥ every member
  floor, and ≥ `previous`.
- Reasons never empty (`NonEmpty` by type). A Critical floor always gives Critical.

#### 8.2 End to end, in memory (`crates/sentinel-pipeline/tests/e2e_synthetic.rs`)
**Intel feed** (user decision, 2026-12-03). In the harness, scenario indicators reach the pipeline
the way OpenCTI intel would in production: as a separate intel input, loaded as the atomic layer's
indicator set.

The steps:
1. **Inputs.** The harness gives the pipeline exactly two inputs, each the union over every scenario
   directory under `siem/incoming/synthetic/scenarios/`:
   - **records:** all `raw.ndjson` lines, merged into one stream ordered by (`time`, `id`), through
     `MemorySource`;
   - **intel:** all `indicators.ndjson` lines, deduplicated by ID, through `intel.paths`.

   Nothing else reaches the pipeline. Not `scenario.json`, not `events.ndjson`, not
   `entities.ndjson`, and not the grouping of records or indicators by scenario. Which events belong
   to which scenario stays restricted to the harness.
2. Run the full pipeline with the real `fingerprints/rules`.
3. Collect the `IncidentMessage`s from `MemorySink` and keep the latest revision per incident ID.
4. Write `predictions.ndjson` to a temp directory.
5. Call `sentinel_eval::score::{load_scenarios, load_predictions, score}`. The library is a
   dev-dependency only.
6. Assert the gates: Critical recall 1.0, completeness, integrity 0, benign leakage 0.

Variants of the same run:
- shuffled input within L;
- every record duplicated;
- a crash at each commit step via `fail_commit_at`, then restart from the signal log;
- bypass on and off.

Each variant must give identical final bundles.

**Scoring rule for Duplicate incidents** (a `sentinel-eval` change in P5, approved by
detection-auditor). A predicted incident with `verdict_id` 10 whose `correlation_uid` names another
predicted incident is folded into that incident, but only if that incident carries a superset of its
members. Otherwise it is scored as its own prediction. Nothing is hidden.

**Shared stream.** Scenarios share one stream, as production would. Cross-scenario joins are
therefore real correlation behaviour, and `sentinel-eval` reports them (benign leakage, precision).
Scenario authors must not hide them by tuning; a cross-scenario join that should not happen is a
correlation bug.

**Command line.** `sentineld replay --dry-run --records <raw.ndjson>... --intel <indicators.ndjson>...
--out <predictions.ndjson>` runs the same code for `/replay` and `/eval-detections`.

#### 8.3 Benchmarks
Benchmarks live in `crates/<crate>/benches/` for `sentinel-normalise` (the plan 0002 follow-up),
`sentinel-fingerprint`, `sentinel-correlate` and `sentinel-pipeline` (§7). The baseline is committed
as JSON under `crates/<crate>/benches/baseline/` so the 10% rule can be checked.

#### 8.4 Separation checks
`crates/sentinel-pipeline/tests/no_ground_truth.rs` fails if any source file in `sentinel-pipeline`,
`sentinel-fingerprint`, `sentinel-correlate`, `sentinel-bus`, `sentinel-ingest` or `sentineld`
contains any of:
- `scenario.json`;
- `Scenario`;
- `expected_incidents`;
- `benign_refs`;
- `restricted_ground_truth`.

The e2e test file is excluded, because it is harness code. This mirrors ADR 0005's check on the
agent network. The intel loader takes file paths only; it has no notion of a scenario.

#### 8.5 Integration tests (`#[ignore]`, run with `/local-stack` once `deploy/docker-compose.yml` exists)
| ID | Proves |
|---|---|
| IT-1 | AMQP round trip: publish the reference raw records → incidents on `sentinel.incidents` with the right routing keys, headers and confirms; acked only after commit |
| IT-2 | Redelivery: kill the consumer mid-epoch, then redelivery, then identical bundles. `x-delivery-count` behaviour is pinned. A poison record ends in `sentinel.raw.dead` with kind `poison`. |
| IT-3 | A second consumer is refused (exclusive) or the behaviour is documented |
| IT-4 | Broker restart: back-pressure, no acks while down, recovery, no loss |
| IT-5 | An unbound routing key: the `mandatory` return is treated as a failure, not lost |
| IT-6 | OpenSearch: bulk-index the scenario with an ingest-time pipeline; tail; restart mid-pass resumes from the checkpoint; a forced PIT expiry reopens; a late-ingested old-`@timestamp` document is read |
| IT-7 | OpenSearch with read-only credentials: any write attempt fails (the role is proved minimal) |

### 9. Dependencies
Every new dependency goes in `[workspace.dependencies]` with a reason comment. Before it is added or
bumped, run `cargo audit` (and `cargo tree -d` to check duplicates). The result goes in the commit
message (security.md). Versions are the current release line. Pin the exact latest patch when the
phase lands.

| Crate | Line | Used by | Reason | New? |
|---|---|---|---|---|
| `serde_json` | workspace (1.0.154) | fingerprint, pipeline, sentineld | Rule files, config, signal log, intel and inventory. Already a workspace dependency. | existing |
| `tokio` | 1.x (repo has 1.54.1) | pipeline, bus, ingest, sentineld | Runtime, bounded `mpsc`, `time`, `signal`, `net`, `sync` | moves to workspace |
| `lapin` | 4 (repo) | bus | AMQP 0-9-1 with confirms. Enable its rustls TLS feature; check its default features. | moves to workspace |
| `opensearch` | 2.4 (repo) | ingest | Official client, rustls | existing |
| `tracing` | 0.1 (repo has 0.1.44) | all I/O crates | Structured logging | moves to workspace |
| `tracing-subscriber` | 0.3 (`fmt`, `json`, `env-filter`) | sentineld | JSON log output | **new** |
| `prometheus-client` | 0.26 (0.26.0 verified on crates.io) | pipeline | Metrics registry and text encoding; small dependency set | **new** |
| `hyper` 1, `hyper-util`, `http-body-util` | 1.x / 0.1 | sentineld | `/healthz`, `/readyz`, `/metrics`. `hyper` is already in the graph through `opensearch`'s HTTP stack; confirm with `cargo tree -i hyper`. | **new direct** |
| `regex` | 1.x | fingerprint | Linear-time regex (performance.md) | **new** |
| `aho-corasick` | 1.x | fingerprint | Multi-literal `contains` per field | **new** |
| `futures-util` | 0.3 | bus | `StreamExt` for the lapin consumer. Already transitive; confirm with `cargo tree -i futures-util`. | **new direct** |
| `anyhow` | 1.x | sentineld only | Top-level errors (rust.md) | **new** |
| `clap` | 4.5 (in sentinel-eval) | sentineld | CLI | moves to workspace |
| `criterion` | 0.x (dev) | benches | Regression benches | **new (dev)** |
| `proptest`, `jsonschema` | workspace | tests | Already pinned. `jsonschema` also validates rule files against `rule.schema.json` in tests. | existing |
| `sentinel-eval` | path (dev) | pipeline e2e test | Scoring as a library | internal |

Deliberately avoided:
- any YAML crate (user decision; rules and config are JSON);
- `tokio-util`: use `watch` instead;
- `rand`/`fastrand`: `RandomState` gives jitter;
- `rayon`: use dedicated threads;
- `xorf`: plan 0004 item 2, if benchmarks need it;
- `ort`: plan 0004 item 9;
- an OpenTelemetry SDK, `axum`, `toml` and a database.

### 10. What waits for plan 0006
- **Independent of 0006:** P1, P2 and P4–P9 work against today's `Registry` through the `Normalise`
  adapter (§4.1) and the six existing classes.
  - P2's key check uses `entity_type_of_observable`, which plan 0006 C2 has already built.
  - (Corrected 2026-12-04, contract-guardian M1. This line used to say P1–P9.)
- **P3 waits for a plan 0006 step.** The reference sequence's session join (§4.4 D2) needs the
  windows-security mapping change in plan 0006, "The session fields": step C3 or follow-up C3a for
  the mapping, C5 to re-derive, and C7 to implement and regenerate the reference scenario.
  - P3 can be built and tested against synthetic events before then.
  - It merges only after C7, because the P3-a/f/g tests run on the regenerated reference records.
- **Waits for 0006:** P10.
  - New OCSF classes (4002, 4003, 6003, 6005, 6006) need accessor-table entries.
  - Observable types such as domain, URL and email need entity mappings.
  - Nine-source registry dispatch needs the adapter update.
  - Fingerprints need to be written for the new sources.
- **Merge-order rule:** whichever lands second fixes the single exhaustive `match` in the accessor
  table and the adapter. Both are one-file changes.

## Work breakdown

Each phase is independently mergeable with `scripts/verify.sh` green. Owners follow `CLAUDE.md`.
Reviewers are listed under Review gates.

| Phase | Owner | Scope (files) | Proving test | Depends on |
|---|---|---|---|---|
| **L** Lead follow-ups | lead | `.agents/rules/detection-engineering.md` (one line: rules are JSON under `fingerprints/rules/`); the same wording in `.claude/agents/detection-engineer.md`, `.claude/skills/new-fingerprint/SKILL.md` and `docs/agentic-dev-team.md`; `performance.md` path list; the `fingerprints` gate in `scripts/verify.sh`; `siem/config/opensearch.yaml` converted to JSON or retired | `scripts/verify.sh` green; no rule or skill still says fingerprints are YAML | none; before P0 merges |
| **P0** Fingerprint library bootstrap | detection-engineer | `fingerprints/README.md` (format from §4.4; pins ATT&CK v20.1 and ATLAS 2026.11), `fingerprints/rule.schema.json`, `fingerprints/rules/**/*.json` for the reference scenario's four analytics plus the sequence's step rules, `fingerprints/coverage.json`, `fingerprints/fingerprints.lock` | Every rule validates against `rule.schema.json` in the `fingerprints` gate (from L); the P2 loader accepts every rule once P2 lands. Every technique checked with `/attack-lookup`. | L (gate) |
| **P0b** Format decisions D1–D7 in the merged library (P0 merged at version 2) | detection-engineer | `fingerprints/rule.schema.json`: `step` (D1); `by`, step `key`, `join`, and the escaped `unmapped.<key>` path form (D2, L3); `observable_types`, `min_confidence` and `kill_chain_phases` (D3); `notes`; `step_only` required. `scripts/fingerprints/check_rules.py`: hash projection, canonical rules, `hash-scheme` header (D4, F-g); coverage slots, levels, Critical-reachable and `benign_refs` rules (D6); `testdata/canonical_vectors.json`. P0 audit Lows: **L-a** `--base` refuses a ref that resolves to `HEAD`; **L-b** on develop in CI the base is `HEAD^1`; **L-c** a version may only increase by 1; **L-d** integers outside i64 are rejected; **L-e** a `true_positive` in `benign_refs` is rejected, and the critical look-alike count uses only `benign_refs` events; **L-f** `--write-lock` with no library prints a message, not a traceback. `fingerprints/README.md`. The rules: `fp-lateral-admin-share-psexec` (step bindings, `by: host`, session join, floor **`medium`**, DA-R2; its three look-alikes `expect: below_high`), `fp-c2-indicator-ip` (D3 fields), every rule's notes moved out of `description` (D5), new `fp-pers-suspicious-service-install` (D7) with scenarios. `coverage.json` in the D6 form. `fingerprints.lock` gains `hash-scheme 2`, and **every rule goes to version 3** once (F-g; no fold). The bump rides with a real change to every rule under the scheme-1 hash, at least the added `notes` (and `step` on the sequence), so the gate's "bumped without a change" check cannot refuse it (DA-Low). `coverage.json` `look_alike` items carry `expect` (DA-R1). `scripts/synthetic/reference_scenario.py` golden and its regenerated examples (§4.7). | `verify.sh data` green at level `p0` against the develop baseline. Python canonical vectors pass. One gate test per Low L-a…L-f. A gate test: a scheme-1 lock with an unchanged rule migrates to scheme 2 with no bump, and a changed rule still needs one. `synthetic repro` reproduces the new golden byte for byte. The golden chain has distinct times for the three sequence techniques, in expected order. No `description` contains "false positive", "evasion" or "evade". | P0 (merged) |
| **P2-pre** Contract: `revoked` on `stix.Indicator` (contract-guardian M2) | rust-pipeline-engineer and opencti-integrator, one branch, one commit via `/contract-change` | `schemas/udm/v2/udm.schema.json` (`stix.Indicator.revoked: {"type": "boolean"}`, and a `$comment` changelog entry under the tightening rule: the date, the addition, and the evidence that no in-repo producer emits `revoked` and no consumer outside the repo reads v2); `crates/sentinel-core` (`Option<bool>`); `crates/sentinel-eval` (validate); `packages/sentinel-udm` (`bool \| None`). The example is the **existing** `schemas/udm/v2/examples/stix-indicator.json` with `"revoked": false` added, not a new file, so `crates/sentinel-core/tests/udm_contract.rs` `EXAMPLES` needs no change (CG-R2). That file is written by `scripts/synthetic/reference_scenario.py` from `indicators[0]` (line 1464), so the field goes into that indicator. The reference scenario's `indicators.ndjson` regenerates with it, and `synthetic repro` must pass. Rollout: `sentinel-core` and `sentinel-eval`, then `sentinel_udm`, then producers (the generator), all in the one commit. Before this commit, no producer sets `revoked`. | Each mirror round-trips the updated example; a non-boolean `revoked` fails validation on both sides; every committed indicator still validates. | none; before P2 merges |
| **P1** Pipeline skeleton | rust-pipeline-engineer | new `crates/sentinel-pipeline`: `Source`/`Sink` traits, `MemorySource`/`MemorySink`, batcher, worker pool, in-order merge, commit controller (no log yet), `classify`, `Normalise` adapter, `DeadLetterKind`, config structs, metrics registry, health state; workspace deps (`tokio`, `tracing` move) | (a) every input record is committed exactly once *after* the sink confirms, or dead-lettered; (b) a slow sink blocks the source, with memory flat over 1M records; (c) the no-unbounded-channel lint; (d) the dead-letter marker test; (e) a caught panic in the normaliser becomes `internal_error` | none |
| **P2** S0 atomic and behavioural | rust-pipeline-engineer (+ detection-engineer reviews semantics) | `crates/sentinel-fingerprint` (it exists with the stubs): JSON rule model and loader, compiler, accessor table with per-class observable names and types (D2), behavioural evaluator, atomic matcher with the intel feed and the D3 filters, Rust canonical JSON and lock recompute (D4), `notes` parsed and dropped (D5); worker integration in `sentinel-pipeline`. **D7, through `/contract-change` with opencti-integrator:** the five overlapping entries leave `schemas/threats/known-threats.v1.json`, `known.rs` and `sentinel_udm.threats`. detection-engineer adds the disjointness gate in `check_rules.py` in the same PR. | §8.1 loader and operator tests, including the D1–D3 load errors. `tests/lock.rs` (D4). The `notes` marker test (D5). Atomic matcher tests (D3). `tests/coverage.rs` (D6). `tests/stub_parity.rs` (D7). The disjointness gate fails on a planted overlap. Every P0b rule loads. On the reference raw records, with the reference indicators as intel, the expected behavioural and atomic hits appear and benign look-alikes produce none. Criterion baseline; `s0_latency` p99 ≤ 50 µs. The D7 change adds the `$comment` changelog line to the catalogue (L1). | P1 (worker hook); P0b for real rules (synthetic test rules until then); **P2-pre** before merge |
| **P3** Sequence engine | rust-pipeline-engineer; detection-engineer raises the coverage level | `sentinel-fingerprint::sequence`, including the read-only `dry_run`: `by` partition, step `key` resolved through `entity_type_of_observable` (D2, M3), `join` variables, join-tuple caps (D2), `sentinel_sequence_join_field_absent_total` (F-c), per-step `related_events[].attacks` (D1). The bench `benches/sequence_dc_rate.rs` sets the `max_join_tuples` default (F-b). The coverage level goes to `p3` (D6). | §8.1 P3-a…i, including 10M keys, the session join (f), the absent-field counter (g), bounded chaff (h) and the step binding (i). The `sequence_dc_rate` result and the chosen default are recorded in the bench baseline. `verify.sh data` green at level `p3`. | P2; **plan 0006 "The session fields" (C3 or C3a, C5, C7)** before merge (§10); **detection-engineer's P3 coverage scenarios** (§4.4 D6, F-j), which start now |
| **P4** Entities, correlation, scoring, bundle, bypass | rust-pipeline-engineer | new `crates/sentinel-correlate` (entities, reorder, correlator, dry-run overlay, S1 trait with `NoS1`); `sentinel-core::score`; `sentinel-core::udm::build` | §8.1 P4-a…k, including the Critical bypass test, the chain order (i), the raise rules (j) and the `attacks` union rule (k); the `MAX_TOTAL_RAISE` parity test (D6); score monotonicity proptest; `build` closure proptest; `check_integrity` empty on all outputs | P1 (types); P3 for sequence findings |
| **P5** End to end in memory and `replay` | rust-pipeline-engineer | stateful-thread driver (with bypass) in `sentinel-pipeline`; `tests/e2e_synthetic.rs` with merged records and merged intel; `tests/no_ground_truth.rs`; the `sentinel-eval` Duplicate-fold rule (§8.2); minimal `crates/sentineld` with `replay --dry-run --records … --intel …` and `check-rules` | §8.2: `sentinel-eval` gates pass on the merged run over all synthetic scenarios, including the shuffle, duplicate and bypass on/off variants. The reference incident is Critical with the sequence at `medium` and no inventory input (§4.6 arithmetic). The sequence's three look-alikes stay below High (`below_high`, DA-R1). The separation test. `verify.sh data` green at coverage level `p5` (D6; detection-engineer raises it). | P0, P2, P3, P4 (P2's intel loader feeds the indicators) |
| **P6a** Contract: dead-letter publishing | rust-pipeline-engineer + opencti-integrator (Python mirror), via `/contract-change` | `schemas/bus-topology.v2.json` (`pipeline` publish on `sentinel.raw.dlx`; `dead_letter_headers`), `crates/sentinel-bus` constants and tests, `packages/sentinel-udm` bus constants and tests | Both mirrors' topology tests assert the new constants; a one-sided change fails | none |
| **P6b** AMQP source and sink | rust-pipeline-engineer | `crates/sentinel-bus`: `AmqpSource`, `AmqpSink` (confirms, `mandatory`, dead-letter publish, reconnect, backoff, generations, suspect isolation) | Unit: generation-stale acks are skipped, backoff bounds, header building. IT-1…IT-5 (`#[ignore]`) once the compose file exists. | P1, P6a |
| **P7** Signal log and recovery | rust-pipeline-engineer | `sentinel-pipeline::wal`; commit-protocol steps 1 and 6; pruning; recovery on start | Crash at each commit step via `fail_commit_at` → restart → identical final bundles and no lost member; torn-tail test; after each commit the log holds only live signals (pruning test); byte cap; start refused unless the directory is `0700` | P4, P5 |
| **P8** Service binary | rust-pipeline-engineer | `crates/sentineld`: `run`, JSON config and env, `Secret`, TLS policy, HTTP endpoint, `tracing-subscriber`, signals, shutdown, `check-config`; `sentineld.example.json` | Config: unknown keys rejected; insecure transport refused without the dev flag; `Debug` redacts; secret keys in the file rejected. Shutdown: SIGTERM mid-stream commits the last epoch within the deadline (`MemorySource`). HTTP: the `/readyz` transitions; requests over 8 KiB refused. The log marker test. Before `run` output can reach the OpenCTI connector, `verify.sh data` is green at coverage level `publish` (D6; detection-engineer raises it, detection-auditor checks). `publish` waits for an inventory input to the harness (open question 11, F-f). | P1, P5; P6b and P9 for the `run` sources |
| **P9** OpenSearch source | rust-pipeline-engineer | `crates/sentinel-ingest`: `OpenSearchSource`, checkpoint file; the `opensearch` config section (`cursor_field`, `settle_lag`, ingest-time sort) | Unit: query JSON built with `json!` (golden); checkpoint atomic write; PIT-expiry classification. IT-6, IT-7. | P1 |
| **P10** Plan 0006 integration | rust-pipeline-engineer; detection-engineer for new rules | accessor entries for the new classes, entity mappings for the new observable types, adapter update; rules for the new sources. The seven remaining known-threat stubs become JSON rules under their IDs, and the catalogue, its schema, `known.rs`, `sentinel_udm.threats` and the catalogue check in `check_ocsf_profile.py` are deleted (D7; rust-pipeline-engineer and opencti-integrator through `/contract-change`). | Every plan 0006 vector flows through the pipeline: each observable maps to an entity. The e2e gates still pass. New rules meet the coverage level in force. `stub_parity.rs` passes for each converted stub before it is deleted. | **plan 0006 C**, P2, P4 |
| **P11** Budgets and docs | rust-pipeline-engineer (benches); architect (docs) | `benches/throughput.rs`, `s0_latency.rs` baselines; `docs/architecture.md` updated to what exists; this plan's Status | ≥ 100k events/s per core class and S0 p99 ≤ 50 µs on the agreed hardware (open question 13) | P5, P8 |

**Parallelism:**
- L, P1 and P6a start at once, in parallel with plan 0006. P0 follows L's gate.
- P0b (the D1–D7 format decisions) and P2-pre (`revoked`) land before P2 merges, because the
  loader and the typed indicator are `deny_unknown_fields`.
- detection-engineer's P3 coverage scenarios (§4.4 D6) start now.
- The plan 0006 session-field step (C3 or C3a, then C7) must merge before P3.
- P2 → P3 → P4 is the critical path.
- P9 needs only P1.
- P7 and P8 follow P5.
- Only P10 waits for plan 0006.

## Review gates
| Phase | contract-guardian | detection-auditor | security-reviewer |
|---|---|---|---|
| P0 | — | yes: format, coverage, look-alikes | — |
| P2-pre | **yes**: `revoked` on `stix.Indicator`, both mirrors, changelog and evidence (M2) | — | yes: the strict reading of `revoked` before and after |
| P0b | yes: the regenerated golden examples; `related_events[].attacks` use (D1) | yes: D1–D7 applied, coverage slots and level, the new service rule | yes: no evasion or false-positive text in `description` (D5) |
| P1 | — | — | yes: dead-letter text, channel bounds |
| P2 | yes: the D7 catalogue change (`/contract-change`) | yes: semantics, eval diff, stub parity, coverage test | yes: `regex` limits, intel loading and the D3 filters, the `notes` marker test |
| P3, P4 | yes: bundle shape, `correlation_uid` and `verdict_id` use; the P3 normaliser session mapping | yes: eval diff; Critical recall; bypass test; join semantics and chaff | — |
| P5 | yes: emitted `IncidentMessage`s validate | yes: runs `/eval-detections`, owns the verdict, approves the Duplicate-fold rule | yes: separation test, intel input path |
| P6a | **yes** | — | yes: broker permissions |
| P6b, P9 | yes: headers and topology | — | yes: TLS, credentials, timeouts, query building |
| P7 | — | — | yes: event content at rest, encrypted volume requirement, pruning, file mode |
| P8 | — | — | yes: secrets, TLS policy, HTTP surface, logs |
| P10 | yes | yes | — |

## Gates (every phase)
`scripts/verify.sh` green: fmt, clippy `-D warnings`, tests, data, and the new `fingerprints` gate.
From P5 on, the `sentinel-eval` gates also apply on the merged synthetic run:
- Critical recall 1.0;
- completeness;
- integrity 0;
- benign leakage 0;
- High precision ≥ the develop baseline.

Hot-path benchmarks must not regress by more than 10%, and `cargo audit` must be clean for new
dependencies.

## Open questions and decisions
1. **Resolved (2026-12-03): rule format is JSON.** Rules and `sentineld` config are JSON parsed with
   `serde_json`; no YAML crate is added. Lead follow-ups are listed in phase L.
2. **Resolved (2026-12-03): intel feed.** Scenario indicators reach the pipeline as a separate intel
   input, merged across scenarios, the way OpenCTI intel would in production. Scenario membership
   never reaches the pipeline (§8.2).
3. **Bundle `revision` field.** Should an optional `revision` (member-finding count, monotone and
   deterministic) be added to `IncidentBundle`, so consumers can keep the newest and ignore stale
   redeliveries? Monotone growth makes it optional. Severity overwrite in OpenCTI upserts is the
   case it protects. It is additive, so the `udm_version` is unchanged. Owner: contract-guardian.
4. **Merge semantics for published incidents** (ADR 0009 §8): the absorbed incident is republished
   with `verdict_id` 10 and `correlation_uid`. Still open: whether the connector should map Duplicate
   to an OpenCTI relationship rather than a second incident (opencti-integrator, plan 0005).
5. **Oversize incidents:** rollover (designed) vs claim-check storage (ADR 0003 mentions both).
6. **Resolved (2026-12-03): Critical bypasses the reorder buffer** (ADR 0009 §4). `reorder.lateness`
   stays 2 s for non-Critical signals. Still open: the bypass candidate filter (floor ≥ High, or a
   sequence's last step) is a first guess; tune it on measured dry-run cost.
7. **Resolved (2026-12-03): one replica, scaling up** (ADR 0009 §5). Still to verify: whether
   RabbitMQ allows an exclusive consumer on the quorum queue in our version (IT-3).
8. **OpenSearch ingest time:** production indices need an `event.ingested`-style field set by an
   ingest pipeline. Without it, the `@timestamp`-with-overlap fallback can miss late documents.
9. **Topology ownership:** who declares the topology in deployment (broker definitions vs services)?
   The `pipeline` user's topology lists no configure permission.
10. **Intel snapshot delivery:** how does the feedback job's output reach the pipeline volume without
    bridging the `intel` and `pipeline` networks? One option is a read-only artefact volume written by
    a job outside both.
11. **Inventory source:** where criticality comes from in production (CMDB export?) and for the
    simulator (its organisation model, which is not label material).
12. **`deploy/docker-compose.yml` does not exist**, so IT-1…IT-7 cannot run until it does. That is an
    architect design task under `/local-stack`. It must also give the pipeline its encrypted signal-log
    volume.
13. **Benchmark hardware class** for the ADR 0008 numbers.
14. **`unpublishable` output has no fallback** (P1 re-review M-d). When the `unpublishable` fallback
    itself cannot be published, nothing else catches the record. Decide whether to retry, hold the
    batch uncommitted, or stop the consumer. Owner: rust-pipeline-engineer, with security-reviewer.
15. **`AmqpSource::prefix_token` contract** (P1 re-review L-b). The AMQP source must map a prefix
    `len` to the delivery tag of record `len - 1`. Pin it with a test when `AmqpSource` is built
    (P3).
16. **`output_factor` default of 32** (P1 re-review M-a). Under the 256 MiB byte budget it allows
    about 7.75 MiB of input bodies per batch. Confirm or retune it with a throughput bench before P3.
17. **Panic payloads whose `Drop` panics.** Dropping such a payload after `catch_unwind` aborts the
    process. `sentineld`'s content-free panic hook and the stage guards must not drop a foreign
    payload on the hot path (leak it, or drop it inside a second `catch_unwind`).
18. **Indicator-derived techniques (deferred by D3).** Should an atomic finding take its techniques
    from the indicator's `mitre-attack` external references? It would need a runtime check that the
    ID exists in the pinned ATT&CK release and a tactic source, and a decision on trusting intel
    against poisoning (ADR 0007). Owner: architect with detection-engineer and security-reviewer,
    once production intel exists.
19. **Per-step maximum gap (D2).** Should a sequence step without join variables (the reference's
    service install) have to follow the previous step within its own `max_gap_secs`, tighter than
    `window_secs`? Decide on the P5 eval diff and the look-alike results. Owner: detection-engineer.
20. **Kerberos variant of the PsExec sequence.** Step 0 requires NTLM, so the same chain over
    Kerberos does not complete the sequence. Only step 1, the admin-share rule, still makes a
    finding of its own, because steps 0 and 2 are `step_only`. Owner:
    detection-engineer, as an evasion item in `coverage.json` (D6) at level `p3`.
21. **The domain-controller logon rate for `sequence_dc_rate` (F-b).** No repo data gives the rate of
    distinct NTLM network-logon sessions per 15 minutes on a domain controller. The lead names a
    source before P3 sizes `max_join_tuples`: a measured production export, or a documented
    simulator profile. Owner: lead, with detection-engineer.
22. **The tier0 raise against the Medium PsExec sequence (DA-R1, DA-R2).** The sequence's
    look-alike "an admin's PsExec to a tier0 host" is `expect: below_high`. With the candidate tier0
    raise (base ≥ Medium, at least one step), a Medium base on a tier0 host reaches High, and the
    look-alike fails. Options:
    - the tier0 raise requires base ≥ High;
    - allow-lists with the two-key rule (plan 0004 item 5);
    - re-declare that look-alike, which needs detection-auditor approval.

    It must be decided before `publish`. It cannot be observed at P5 (no inventory, F-f). Owner:
    detection-engineer, with detection-auditor.

## Status
In progress, 2026-12-04. P1 is built: `crates/sentinel-pipeline` (source and sink traits, in-memory
source and sink, classify, dead-letter reasons, micro-batching, in-order merge, the epoch commit
protocol, `Pipeline::run`; 54 tests). Its maker's notes: bus constants reach it through
`ClassifyPolicy` to avoid a dependency cycle; `SourceBatch.seq` was dropped; merge has a semaphore
of 4 x workers; `sentineld` will need a content-free panic hook. The P1 security review's fixes have
landed (suspect isolation with `Source::prefix_token`, a liveness watchdog, the `unpublishable`
fallback, the routing check before normalise, 64-byte source types, 256-byte reasons and a byte
budget), and so have the re-review's (M-a to M-c, L-a). Contract follow-up F5 has landed: the
CloudEvents `type` segment is a bounded source type equal to `sentinelsourcetype`; open questions 14 to 17 come
from that re-review. Phase L is done (2026-12-04): the detection rule, agent, skill and team doc say rules are JSON, the
`performance.md` and `detection-engineering.md` path lists name `sentinel-correlate` and `sentineld`,
the `fingerprints` gate runs in `verify.sh data`, and `siem/config/opensearch.yaml` is retired.
P6a has landed (2026-12-04; contract-guardian and security-reviewer approved with fixes, which are in): `schemas/bus-topology.v2.json` lets the `pipeline` user publish to `sentinel.raw.dlx` and names the `dead_letter_headers` (kind, reason, stage, and the trust rule: authoritative only with no `x-death` and `user_id` = `pipeline`); `topology_version` stays 2 (additive; no queue argument changed). `sentinel-bus` and `sentinel_udm.bus` mirror it, and `crates/sentinel-bus/tests/dead_letter_contract.rs` ties the header values to `sentinel-pipeline`. No AMQP I/O yet: until P6b the fallback of §3.6 stands. P0 has merged to develop: the library is at version 2, with a lock checked against a git baseline. Its audit's Lows L-a to L-f go to P0b. P0b, P2-pre, P2 to P5 and P6b to P11 are not started. Plan 0006 C2 has merged, so `entity_type_of_observable` and `OBSERVABLE_TYPES` exist in `sentinel-core`. Ahead of P2, `crates/sentinel-fingerprint` holds the
known-threat stubs: the `KnownThreat` enum from `schemas/threats/known-threats.v1.json` with one fixed
predicate per threat over a normalised OCSF event (no rule loader, no pipeline wiring, no benches).
P2 replaces each stub with the JSON fingerprint of the same id and adds the criterion baseline. ADR 0009 is Accepted (2026-12-03). Open questions 1, 2,
6 and 7 were decided by the user on 2026-12-03; the rest are open.

Decided before P2 (2026-12-04). These are the rule-format questions from the detection-auditor's
P0 review, recorded in ADR 0013 (Proposed). They are decided, not built: P0b applies them to the
library and P2/P3 build them.

They were revised the same day after the contract-guardian review (M1–M3, L1–L5) and the
detection-auditor review (F-a to F-j):
- the session join is a plan 0006 mapping step, and P3 waits for it (§10);
- `revoked` is added to `stix.Indicator` by P2-pre;
- the step key resolves through `entity_type_of_observable`;
- progression needs three distinct findings on three distinct events;
- the chaff guarantee is bounded;
- an indicator with no origin label never matches;
- Critical-reachable rules need ≥ 3 look-alikes;
- `publish` waits for an inventory input;
- P0b bumps every rule to version 3 and adds a hash-scheme line.

| # | Decision | Where | Owner and proving test |
|---|---|---|---|
| D1 | Sequence `attack` entries carry `step`; the binding travels in `related_events[].attacks`; the chain sorts by (`first_seen`, step rank, technique ID); the golden example follows (auditor H6) | §4.4 sequence, §4.7 | detection-engineer (P0b: schema, rule, golden), `synthetic repro`; rust-pipeline-engineer P2 loader errors, P3-i, P4-i |
| D2 | `by` entity type + per-step observable `key` (resolved by `entity_type_of_observable`) + `join` variables; absent join fields counted; the reference joins on the logon session, mapped by plan 0006 "The session fields" (C3/C3a, C5, C7) before P3 merges; escaped `unmapped.<key>` paths | §4.4 sequence, fields, evaluator; §10 | lead (plan 0006 mapping); rust-pipeline-engineer C7 vector test, P3-f, g, h; detection-engineer (P0b rule) |
| Lead | P0 shipped the sequence at `high`; P0b drops it to `medium` (DA-R2); the reference Critical comes from its LSASS/C2 base plus §4.6 raises, with the arithmetic shown; raise conditions test the base, never the running severity (DA-R3); "a completed sequence" is no longer a raise; no finding's own evidence raises it (asset criticality may); progression needs three distinct findings on three distinct events | §4.4, §4.6 | detection-engineer (P0b rule, raise sizes); rust-pipeline-engineer P4-j; P5 Critical recall without inventory |
| D3 | `indicator_types` → `observable_types`; pinned STIX-type → entity map; optional `min_confidence` and `kill_chain_phases` (no phases = no phase-filtered match, counted); validity in event time, origin (missing = never matches, counted), revoked (strict until P2-pre) and `benign` always enforced; techniques from the rule only | §4.4 atomic | rust-pipeline-engineer + opencti-integrator P2-pre; detection-engineer (P0b schema and C2 rule); rust-pipeline-engineer P2 atomic matcher tests |
| D4 | Lock hash excludes `title`, `description`, `references`, `notes`; canonical JSON pinned (i64 integers, duplicate keys rejected, code-point key order sorted explicitly in Rust, escaping, no defaults filled); `hash-scheme` header; P0b bumps every rule 2 → 3 once | §4.4 version discipline | detection-engineer (P0b gate, vectors, Lows L-a–L-f); rust-pipeline-engineer P2 `tests/lock.rs` |
| D5 | Engineering notes in a never-published `notes` object | §4.4 field table | detection-engineer (P0b); rust-pipeline-engineer P2 marker test |
| D6 | Coverage slots `true_positive`, `true_negative`, `look_alike`, `evasion`, `edge_case`, per-slot `gap`; levels `p0` → `p3` → `p5` → `publish`; `look_alike` `expect` is `no_match` or `below_high` (floor ≤ medium only; judged at P5); ≥ 1 look-alike per non-step-only rule at `p5`; ≥ 3 for Critical-reachable rules; only `benign_refs` events count; `publish` blocked until the harness has an inventory | §4.4 coverage | detection-engineer: P3 coverage scenarios starting now, level raises in the P3, P5 and publishing PRs; detection-auditor checks; P2 `tests/coverage.rs`; P4 `MAX_TOTAL_RAISE` parity |
| D7 | Known-threat catalogue retired in favour of the library: `fp-pers-suspicious-service-install` becomes a JSON rule (P0b); overlaps leave the catalogue with a disjointness gate and a `$comment` changelog, no catalogue version bump (P2); the rest convert in P10 | §4.4 catalogue | detection-engineer (P0b rule, gate); rust-pipeline-engineer + opencti-integrator `/contract-change` (P2), `tests/stub_parity.rs` |

Carried from the P6a review (2026-12-04), one line each, not yet built:
- **P6b, M2 (a, b):** `AmqpSink` sets `user_id=pipeline` on dead letters and builds a fresh header table: the three typed headers and the pipeline's own `x-udm-version`. Nothing inbound is copied under those names, and inbound `x-sentinel-*`, `x-death`, `x-first-death-*`, `x-last-death-*` and `x-delivery-count` are never copied. For replay, the original UDM version and content type may be kept as `x-sentinel-original-udm-version` and `x-sentinel-original-content-type` (outside the `x-sentinel-dead-letter-*` prefix), each capped at 256 bytes and omitted, with a note, when longer; they are the producer's values and untrusted, and `docs/developer/schemas.md` says so. `traceparent` is kept only if it parses as W3C; `tracestate` is dropped. The reduced `unpublishable` letter drops every copied header (ADR 0009 §6: fixed, minimal headers); copied headers are the likeliest reason the full letter was refused.
- **P6b, M2 (c):** `AmqpSource` dead-letters any incoming `sentinel.raw` record that carries `x-sentinel-*`, `x-death`, `x-first-death-*` or `x-last-death-*` as `malformed` ("reserved header present"), with a metric. The existing `redelivered` gate on `x-delivery-count` stays. When this widening reaches the contract, add a sibling key (for example `header_prefixes_absent`) beside `authoritative_when.header_absent`; turning that string into a list is not additive. `sentineld` refuses to turn on dead-letter publishing unless its broker user is `pipeline`. Callers of `dead_letter_headers_authoritative` set `has_x_death` when the key is present, whatever its value or type, and treat any `x-first-death-*`/`x-last-death-*` header as a broker death marker too; both predicates' docs say so.
- **P6b, L2:** the header builder accepts only a `DeadLetterReason`, and its values are pinned as `AMQPValue::LongString`. The routing key is the original `raw.<source_type>` only if it passed `classify`'s shape check and matched the source type; otherwise it is empty (the DLX is fanout), so an attacker-chosen key is never echoed. The marker test includes a hostile routing key. The marker test is extended to the whole publish: headers, properties and routing key.
- **P6b, M3:** before dead-letter publishing turns on, a policy bounds every `sentinel.*.dead` queue (`max-length-bytes`, `overflow: drop-head`, never `reject-publish`) with a TTL. Add a depth alert and a per-`source_type` dead-letter rate metric.
- **P6b blocker, M4:** the simulator publisher (`simulator/emitter/publishers/rabbitmq.py`) must send `sentinel_udm.bus.CONTENT_TYPE` and `x-udm-version`, with a contract test, and IT-1 runs before P6b merges. **Done (2026-12-04)** except IT-1: the publisher sends both, and `simulator/tests/test_publisher_contract.py` pins them to the topology and the UDM version const. IT-1 still runs before P6b merges.
- **Replay and triage tooling, M2 (d):** replay strips `x-sentinel-*`, `x-death`, `x-first-death-*` and `x-last-death-*` before republishing to `sentinel.raw` (otherwise M2 (c) dead-letters every replayed record again), and its triage view applies `dead_letter_headers_authoritative`.
- **P9, M5:** an OpenSearch-sourced dead letter carries a reference (index, `_id`, cursor), not the body, or the queue gets an inspector-only ACL and a TTL. The P9 security review decides which.
- **Deployment, open question 9, L1:** render the permission regexes from `USERS`, anchored and escaped (for example pipeline write `^(sentinel\.incidents|sentinel\.raw\.dlx)$`, read `^sentinel\.raw\.normalise$`, configure `^$`). A test checks that each regex matches nothing else in the topology. No service, bootstrap or operator user on the `sentinel` vhost carries the `impersonator` tag (RabbitMQ skips the `user_id` check for it), and broker user names equal the contract's `users` keys: a rename fails safe but silently voids the trust rule.
