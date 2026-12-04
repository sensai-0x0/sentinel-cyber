# Plan 0007: Rust pipeline service (`sentineld`): ingest, S0, correlation, scoring, publish

- Status: **In progress**. Phase P1 (`crates/sentinel-pipeline`) is built and the P6a contract change has landed; see Status at the end.
  When this plan was written there was no fingerprint engine, no
  correlation, no scoring and no service binary. What exists: `sentinel-core` (UDM v2 types, IDs,
  integrity), `sentinel-normalise` (six Windows mappings, `Registry`, `DeadLetterKind`),
  `sentinel-ingest` (OpenSearch client construction only), `sentinel-bus` (topology declaration only),
  `sentinel-eval` (validate, score).
- Decisions:
  - **ADR 0009, Accepted 2026-12-03:** staged process, epoch commits, signal log, event time with a
    Critical bypass, one replica, dead-letter publishing, OpenSearch tailing, upsert. It builds on
    ADR 0002, 0003, 0005, 0006 and 0008.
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
| `version` | positive integer. Bump it on **any** logic change, because finding IDs include it. |
| `layer` | `atomic` \| `behavioural` \| `sequence` \| `statistical` |
| `title`, `description` | trusted text; may reach OpenCTI |
| `attack` | at least one entry; sub-techniques where they exist (detection-engineering.md); ATT&CK or ATLAS |
| `confidence` | 0..=100, base confidence |
| `severity_floor` | `informational` \| `low` \| `medium` \| `high` \| `critical` (`critical` = Critical floor, ADR 0008) |
| `match` | behavioural only. `class` and `activity` use OCSF names (here 1007 and Open). Integers are decimal; 4112 is `0x1010`. |
| `step_only` | `true` = feeds sequences and makes no finding alone |

- **Operators:** `equals`, `equals_ci`, `in`, `in_ci`, `contains_ci`, `starts_with_ci`,
  `ends_with_ci`, `regex`, `exists`, `mask_any`, `mask_all`, `gt`, `lt`, `cidr`, and `any`/`all`/`none`
  groups.
  - `regex` uses the `regex` crate, with `size_limit` and `dfa_size_limit` set at compile time.
  - `_ci` means Unicode simple case folding.
  - Every `contains_ci` literal for one field across all rules compiles into one Aho-Corasick
    automaton per field.
- **Fields** are OCSF attribute paths, and `unmapped.<dotted source path>` is allowed. At load each
  path resolves through a per-class accessor table to a typed accessor (`fn(&OcsfEvent) -> Field<'_>`).
  - An unknown (class, path), or an operator that does not fit the field's type, is a **load error**.
    A rule can never be silently always-false (plan 0004 item 3).
  - The accessor table is the one exhaustive `match` on `OcsfEvent`. When plan 0006 adds classes,
    the build breaks in exactly that file.
- **`atomic`:**
  ```json
  { "atomic": { "fields": ["dst_endpoint.ip"], "indicator_types": ["ipv4-addr"] } }
  ```
  - It matches field values against the **intel feed**: STIX 2.1 `indicator` objects with simple
    equality patterns, loaded from `intel.paths` (NDJSON). Values are compared after
    `normalise_key`.
  - A hit sets `osint[].uid` = the indicator ID, and the bundle carries that indicator (closure:
    `finding_intel_unresolved`).
  - The feed reloads on change and swaps an `Arc` atomically. A bad file keeps the previous snapshot.
    v1 uses a `HashMap`; plan 0004 item 2 adds the xor filter and Aho-Corasick.
  - In production the feed is OpenCTI intel from the feedback job. In the harness it is the scenarios'
    `indicators.ndjson` (§8.2).
- **`sequence`:**
  ```json
  {
    "sequence": {
      "key": "device.hostname",
      "window_secs": 900,
      "order": "strict",
      "steps": [
        { "ref": "fp-auth-network-logon-service-account" },
        { "ref": "fp-smb-admin-share" },
        { "ref": "fp-service-install-remote" }
      ]
    }
  }
  ```
  - `key` is the observable name whose entity every step must share.
  - `window_secs` is measured in event time, from the first step to the last.
  - `order` is `strict` or `any`.
  - Steps reference behavioural rules by ID, and those may be `step_only`. The loader rejects any
    cycle or unknown `ref`.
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
- **Version discipline:** `fingerprints/fingerprints.lock` lists `id, version, sha256 of the
  canonical JSON` (keys sorted, no insignificant whitespace). The `verify.sh` gate fails if a rule's
  hash changes and its version does not.
- **Coverage stays outside the runtime.** The true-positive and true-negative scenario links live in
  `fingerprints/coverage.json`, read only by `verify.sh` and `detection-auditor`. Runtime rule files
  must not name scenarios (evals.md: no labels or revealing scenario names in fingerprints).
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
  - State per (sequence rule, key entity) is a time-sorted buffer of step matches. It is bounded to
    `sequence.max_per_step` (8) per step, so a flood of one step kind cannot evict another.
  - When a match is inserted, out of order included, the engine searches for the earliest complete
    ordered match within the window, using lexicographic earliest by (time, uid). A match emits a
    sequence finding over all its step events, with a deterministic ID.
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
| step matches per key per step | 8 | oldest |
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
    - a completed sequence;
  - statistical-layer raises are capped at High;
  - no averages anywhere, because they are not monotone. Confidence is the max of the finding
    confidences.
- **Floors:**
  - result ≥ every member finding's severity (integrity `severity_below_member`);
  - result ≥ `previous` (the last published severity, provisional revisions included, kept in state
    and in the signal log);
  - a Critical floor stays Critical.
- **Reasons:**
  - the first reason always names the highest floor: "fingerprint `<id>`@`<v>` floor `<sev>`";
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
- `chain`: one step per technique (sub-technique if present). `first_seen` and `last_seen` come from
  the citing findings' events, the step `finding_refs` are those findings, and steps are sorted by
  `first_seen`, then technique ID.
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
  - every invalid-rule class is a load error: unknown key (`deny_unknown_fields`), unknown field,
    operator/type mismatch, unknown `ref`, cycle, critical statistical rule, duplicate ID, bad
    technique;
  - every rule in `fingerprints/rules` validates against `fingerprints/rule.schema.json` *and*
    loads;
  - property test: a random valid rule round-trips through `load → canonical JSON → load`.
- Behavioural: truth tables per operator. Property test: Unicode case folding agrees with a
  reference implementation.
- Sequence (P3):
  - `a`: the reference chain is found;
  - `b`: any permutation of arrivals within the window finds the same match;
  - `c`: a split across keys is not matched;
  - `d`: a slow chain outside the window is not matched;
  - `e`: caps hold at 10M keys, with eviction counted.
- Correlator (P4):
  - `a`: incidents are invariant under arrival permutations within L;
  - `b`: `build` gives zero integrity violations for random member sets;
  - `c`: final output is byte-identical for permutations within L;
  - `d`: merge picks the earliest seed and marks the absorbed incident Duplicate;
  - `e`: hub entities never join;
  - `f`: origins never mix;
  - `g`: rollover keeps every member across the successor bundles.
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
- **Independent of 0006:** P1–P9 work against today's `Registry` through the `Normalise` adapter
  (§4.1) and the six existing classes.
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
| **P1** Pipeline skeleton | rust-pipeline-engineer | new `crates/sentinel-pipeline`: `Source`/`Sink` traits, `MemorySource`/`MemorySink`, batcher, worker pool, in-order merge, commit controller (no log yet), `classify`, `Normalise` adapter, `DeadLetterKind`, config structs, metrics registry, health state; workspace deps (`tokio`, `tracing` move) | (a) every input record is committed exactly once *after* the sink confirms, or dead-lettered; (b) a slow sink blocks the source, with memory flat over 1M records; (c) the no-unbounded-channel lint; (d) the dead-letter marker test; (e) a caught panic in the normaliser becomes `internal_error` | none |
| **P2** S0 atomic and behavioural | rust-pipeline-engineer (+ detection-engineer reviews semantics) | new `crates/sentinel-fingerprint`: JSON rule model and loader, compiler, accessor table, behavioural evaluator, atomic matcher with the intel feed; worker integration in `sentinel-pipeline` | §8.1 loader and operator tests; every P0 rule loads; on the reference raw records, with the reference indicators as intel, the expected behavioural and atomic hits appear and benign look-alikes produce none; criterion baseline; `s0_latency` p99 ≤ 50 µs | P1 (worker hook); P0 for real rules (synthetic test rules until then) |
| **P3** Sequence engine | rust-pipeline-engineer | `sentinel-fingerprint::sequence`, including the read-only `dry_run` | §8.1 P3-a…e, including 10M keys | P2 |
| **P4** Entities, correlation, scoring, bundle, bypass | rust-pipeline-engineer | new `crates/sentinel-correlate` (entities, reorder, correlator, dry-run overlay, S1 trait with `NoS1`); `sentinel-core::score`; `sentinel-core::udm::build` | §8.1 P4-a…h, including the Critical bypass test; score monotonicity proptest; `build` closure proptest; `check_integrity` empty on all outputs | P1 (types); P3 for sequence findings |
| **P5** End to end in memory and `replay` | rust-pipeline-engineer | stateful-thread driver (with bypass) in `sentinel-pipeline`; `tests/e2e_synthetic.rs` with merged records and merged intel; `tests/no_ground_truth.rs`; the `sentinel-eval` Duplicate-fold rule (§8.2); minimal `crates/sentineld` with `replay --dry-run --records … --intel …` and `check-rules` | §8.2: `sentinel-eval` gates pass on the merged run over all synthetic scenarios, including the shuffle, duplicate and bypass on/off variants; the separation test | P0, P2, P3, P4 (P2's intel loader feeds the indicators) |
| **P6a** Contract: dead-letter publishing | rust-pipeline-engineer + opencti-integrator (Python mirror), via `/contract-change` | `schemas/bus-topology.v2.json` (`pipeline` publish on `sentinel.raw.dlx`; `dead_letter_headers`), `crates/sentinel-bus` constants and tests, `packages/sentinel-udm` bus constants and tests | Both mirrors' topology tests assert the new constants; a one-sided change fails | none |
| **P6b** AMQP source and sink | rust-pipeline-engineer | `crates/sentinel-bus`: `AmqpSource`, `AmqpSink` (confirms, `mandatory`, dead-letter publish, reconnect, backoff, generations, suspect isolation) | Unit: generation-stale acks are skipped, backoff bounds, header building. IT-1…IT-5 (`#[ignore]`) once the compose file exists. | P1, P6a |
| **P7** Signal log and recovery | rust-pipeline-engineer | `sentinel-pipeline::wal`; commit-protocol steps 1 and 6; pruning; recovery on start | Crash at each commit step via `fail_commit_at` → restart → identical final bundles and no lost member; torn-tail test; after each commit the log holds only live signals (pruning test); byte cap; start refused unless the directory is `0700` | P4, P5 |
| **P8** Service binary | rust-pipeline-engineer | `crates/sentineld`: `run`, JSON config and env, `Secret`, TLS policy, HTTP endpoint, `tracing-subscriber`, signals, shutdown, `check-config`; `sentineld.example.json` | Config: unknown keys rejected; insecure transport refused without the dev flag; `Debug` redacts; secret keys in the file rejected. Shutdown: SIGTERM mid-stream commits the last epoch within the deadline (`MemorySource`). HTTP: the `/readyz` transitions; requests over 8 KiB refused. The log marker test. | P1, P5; P6b and P9 for the `run` sources |
| **P9** OpenSearch source | rust-pipeline-engineer | `crates/sentinel-ingest`: `OpenSearchSource`, checkpoint file; the `opensearch` config section (`cursor_field`, `settle_lag`, ingest-time sort) | Unit: query JSON built with `json!` (golden); checkpoint atomic write; PIT-expiry classification. IT-6, IT-7. | P1 |
| **P10** Plan 0006 integration | rust-pipeline-engineer; detection-engineer for new rules | accessor entries for the new classes, entity mappings for the new observable types, adapter update; rules for the new sources | Every plan 0006 vector flows through the pipeline: each observable maps to an entity; the e2e gates still pass; new rules have TP and TN coverage | **plan 0006 C**, P2, P4 |
| **P11** Budgets and docs | rust-pipeline-engineer (benches); architect (docs) | `benches/throughput.rs`, `s0_latency.rs` baselines; `docs/architecture.md` updated to what exists; this plan's Status | ≥ 100k events/s per core class and S0 p99 ≤ 50 µs on the agreed hardware (open question 13) | P5, P8 |

**Parallelism:**
- L, P1 and P6a start at once, in parallel with plan 0006. P0 follows L's gate.
- P2 → P3 → P4 is the critical path.
- P9 needs only P1.
- P7 and P8 follow P5.
- Only P10 waits for plan 0006.

## Review gates
| Phase | contract-guardian | detection-auditor | security-reviewer |
|---|---|---|---|
| P0 | — | yes: format, coverage, look-alikes | — |
| P1 | — | — | yes: dead-letter text, channel bounds |
| P2 | — | yes: semantics, eval diff | yes: `regex` limits, intel loading |
| P3, P4 | yes: bundle shape, `correlation_uid` and `verdict_id` use | yes: eval diff; Critical recall; bypass test | — |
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
P6a has landed (2026-12-04; contract-guardian and security-reviewer approved with fixes, which are in): `schemas/bus-topology.v2.json` lets the `pipeline` user publish to `sentinel.raw.dlx` and names the `dead_letter_headers` (kind, reason, stage, and the trust rule: authoritative only with no `x-death` and `user_id` = `pipeline`); `topology_version` stays 2 (additive; no queue argument changed). `sentinel-bus` and `sentinel_udm.bus` mirror it, and `crates/sentinel-bus/tests/dead_letter_contract.rs` ties the header values to `sentinel-pipeline`. No AMQP I/O yet: until P6b the fallback of §3.6 stands. P0, P2 to P5 and P6b to P11 are not started. Ahead of P2, `crates/sentinel-fingerprint` holds the
known-threat stubs: the `KnownThreat` enum from `schemas/threats/known-threats.v1.json` with one fixed
predicate per threat over a normalised OCSF event (no rule loader, no pipeline wiring, no benches).
P2 replaces each stub with the JSON fingerprint of the same id and adds the criterion baseline. ADR 0009 is Accepted (2026-12-03). Open questions 1, 2,
6 and 7 were decided by the user on 2026-12-03; the rest are open.

Carried from the P6a review (2026-12-04), one line each, not yet built:
- **P6b, M2 (a, b):** `AmqpSink` sets `user_id=pipeline` on dead letters and builds a fresh header table: the three typed headers and the pipeline's own `x-udm-version`. Nothing inbound is copied under those names, and inbound `x-sentinel-*`, `x-death`, `x-first-death-*`, `x-last-death-*` and `x-delivery-count` are never copied. For replay, the original UDM version and content type may be kept as `x-sentinel-original-udm-version` and `x-sentinel-original-content-type` (outside the `x-sentinel-dead-letter-*` prefix), each capped at 256 bytes and omitted, with a note, when longer; they are the producer's values and untrusted, and `docs/developer/schemas.md` says so. `traceparent` is kept only if it parses as W3C; `tracestate` is dropped. The reduced `unpublishable` letter drops every copied header (ADR 0009 §6: fixed, minimal headers); copied headers are the likeliest reason the full letter was refused.
- **P6b, M2 (c):** `AmqpSource` dead-letters any incoming `sentinel.raw` record that carries `x-sentinel-*`, `x-death`, `x-first-death-*` or `x-last-death-*` as `malformed` ("reserved header present"), with a metric. The existing `redelivered` gate on `x-delivery-count` stays. When this widening reaches the contract, add a sibling key (for example `header_prefixes_absent`) beside `authoritative_when.header_absent`; turning that string into a list is not additive. `sentineld` refuses to turn on dead-letter publishing unless its broker user is `pipeline`. Callers of `dead_letter_headers_authoritative` set `has_x_death` when the key is present, whatever its value or type, and treat any `x-first-death-*`/`x-last-death-*` header as a broker death marker too; both predicates' docs say so.
- **P6b, L2:** the header builder accepts only a `DeadLetterReason`, and its values are pinned as `AMQPValue::LongString`. The routing key is the original `raw.<source_type>` only if it passed `classify`'s shape check and matched the source type; otherwise it is empty (the DLX is fanout), so an attacker-chosen key is never echoed. The marker test includes a hostile routing key. The marker test is extended to the whole publish: headers, properties and routing key.
- **P6b, M3:** before dead-letter publishing turns on, a policy bounds every `sentinel.*.dead` queue (`max-length-bytes`, `overflow: drop-head`, never `reject-publish`) with a TTL. Add a depth alert and a per-`source_type` dead-letter rate metric.
- **P6b blocker, M4:** the simulator publisher (`simulator/emitter/publishers/rabbitmq.py`) must send `sentinel_udm.bus.CONTENT_TYPE` and `x-udm-version`, with a contract test, and IT-1 runs before P6b merges. **Done (2026-12-04)** except IT-1: the publisher sends both, and `simulator/tests/test_publisher_contract.py` pins them to the topology and the UDM version const. IT-1 still runs before P6b merges.
- **Replay and triage tooling, M2 (d):** replay strips `x-sentinel-*`, `x-death`, `x-first-death-*` and `x-last-death-*` before republishing to `sentinel.raw` (otherwise M2 (c) dead-letters every replayed record again), and its triage view applies `dead_letter_headers_authoritative`.
- **P9, M5:** an OpenSearch-sourced dead letter carries a reference (index, `_id`, cursor), not the body, or the queue gets an inspector-only ACL and a TTL. The P9 security review decides which.
- **Deployment, open question 9, L1:** render the permission regexes from `USERS`, anchored and escaped (for example pipeline write `^(sentinel\.incidents|sentinel\.raw\.dlx)$`, read `^sentinel\.raw\.normalise$`, configure `^$`). A test checks that each regex matches nothing else in the topology. No service, bootstrap or operator user on the `sentinel` vhost carries the `impersonator` tag (RabbitMQ skips the `user_id` check for it), and broker user names equal the contract's `users` keys: a rename fails safe but silently voids the trust rule.
