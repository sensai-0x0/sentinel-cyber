# Plan 0007: Rust pipeline service (`sentineld`): ingest, S0, correlation, scoring, publish

- Status: **Proposed**. Nothing in this plan is built. Today there is no fingerprint engine, no
  correlation, no scoring and no service binary. What exists: `sentinel-core` (UDM v2 types, IDs,
  integrity), `sentinel-normalise` (six Windows mappings, `Registry`, `DeadLetterKind`),
  `sentinel-ingest` (OpenSearch client construction only), `sentinel-bus` (topology declaration only),
  `sentinel-eval` (validate, score).
- Decisions: ADR 0009 (runtime: staged process, epoch commits, signal log, event time, one replica,
  dead-letter publishing, OpenSearch tailing, upsert). It builds on ADR 0002, 0003, 0005, 0006 and 0008.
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
- Bundle building and publishing.
- Dead letters, the signal log and recovery.
- The `sentineld` binary: config, TLS, health, metrics, logging, shutdown, and `replay --dry-run`.
- Benchmarks and tests.
- The fingerprint rule format and its loader. Rule *content* comes from `detection-engineer`.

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
| 1 | Never silently drop a Critical | Ack only after the output is durable (§3.3). Every failure path in §5 ends in one of two places: a forwarded incident at rule severity with a reason, or a dead letter with a typed reason. The signal log survives crashes. A publish is retried forever, and while it fails the pipeline applies back-pressure. |
| 2 | Only High and Critical reach OpenCTI; incidents carry all members | Routing goes through `sentinel_bus::routing_key`. Medium is published for analysis, and only High and Critical bind to the OpenCTI queue. Low findings join incidents as members. |
| 3 | Nothing left behind | The bundle builder derives entities, indicators and chain from the member events and findings, so closure holds by construction. `check_integrity` runs on every bundle. Normalisation keeps `unmapped` and `raw_data` (unchanged). Oversized incidents roll over; members are never dropped. |
| 4 | Every incident explains itself | Triage reasons are `NonEmpty`, built from the seed finding first. Every raise, late arrival, fault and integrity code adds a reason. |
| 5 | Severity is monotonic | Scoring is max-plus-bounded-raises over monotone predicates (§4.6). A property test checks it. A published severity is a floor for every later revision. |
| 6 | Idempotent everywhere | IDs come from `sentinel_core::udm::ids`. Member sets are keyed by ID. Redelivery and replay upsert. |
| 7 | Event content is hostile | No content in logs, metrics labels, dead-letter reasons, titles or triage reasons (§4.8). Regexes use the `regex` crate only. Size limits apply before any parse. |
| 8 | One canonical model | Two additive contract changes (dead-letter headers, optional `revision`) go through `/contract-change`. |
| 9 | Synthetic stays synthetic | State is partitioned by origin, so no incident mixes origins. Bundles carry their origin. The connector enforces the policy (unchanged). |
| 10 | Ground truth stays restricted | Pipeline crates never read `scenario.json` or the `Scenario` type, and a test enforces it (§8.4). The end-to-end test feeds `raw.ndjson` only, plus intel subject to open question 2. |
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
| `sentinel-fingerprint` (new) | yes | The rule model, a loader from `&str`, a compiler to typed predicates, the atomic matcher, the behavioural evaluator, the sequence engine and the OCSF field-accessor table. No filesystem: the caller passes the text in. |
| `sentinel-correlate` (new) | yes | Entity extraction and enrichment, the reorder buffer and watermark, the correlator (incidents, merge, rollover, eviction), the S1 trait, and `Signal`/`Revision` types. Time is passed in as event-time `u64` ms. |
| `sentinel-pipeline` (new) | no (tokio) | The `Source` and `Sink` traits; `MemorySource` and `MemorySink`; the batcher; the worker pool; the in-order merge; the stateful-thread driver; the commit controller; the signal log; dead-letter types; config structs; the metrics registry; health state. There are no network clients here, so the whole pipeline runs in tests without a broker. |
| `sentinel-bus` | no | Existing topology code, plus `AmqpSource` and `AmqpSink`. The latter does publisher confirms, `mandatory`, and dead-letter publishing. |
| `sentinel-ingest` | no | Existing client code, plus `OpenSearchSource` (PIT, `search_after`, checkpoint). |
| `sentineld` (new, bin) | no | `main`, CLI (`run`, `replay --dry-run`, `check-config`, `check-rules`), config and env loading, TLS policy, the HTTP endpoint (`/healthz`, `/readyz`, `/metrics`), signals and shutdown. `anyhow` only here. |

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
- After parse, the routing key must equal `raw.<sentinelsourcetype>` (`sentinel_bus::raw_routing_key`).
  A mismatch is `malformed`, with the reason "routing key does not match source type". It is a
  spoofing or bug signal.
- Commit: `basic.ack(delivery_tag, multiple = true)`, only if the token's `generation` equals the
  current channel generation. After a reconnect, the stale tags are void. The broker redelivers
  those messages, and they upsert.
- Reconnect with backoff (§5.4). Each connect declares the topology with a timeout, or checks it
  passively where the user lacks configure permission (open question 9).
- `x-delivery-count` semantics differ across RabbitMQ versions. IT-2 pins the behaviour of the
  broker in the local stack, and the code reads the header without assuming it is present.

#### 2.3 `OpenSearchSource` (`sentinel-ingest`)
- Index patterns map to `sentinelsourcetype`, from `siem/config/opensearch.yaml` and
  `sources.yaml`. Each record becomes a RawRecord CloudEvent with these fields:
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
- Checkpoint: per index pattern, `{cursor_field, value, pit-independent}`. It is written atomically
  at commit: write a temp file, `fsync`, rename, `fsync` the directory.
- Read-only credentials:
  - A role with `read` and PIT create/delete on the configured patterns only. Verify the action names
    against the deployed OpenSearch Security plugin.
  - No write, no index admin.
  - The checkpoint is local, never in OpenSearch.
- Queries are built with typed `serde_json::json!` values, never `format!` (security.md).

#### 2.4 `MemorySource` (`sentinel-pipeline`)
- It is built from a `Vec<Vec<u8>>` or an NDJSON file (`replay`). Its `CommitToken::Memory(offset)`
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
  | Commit | an epoch: `commit.interval` 250 ms or `commit.max_records` 8192 (ADR 0009 §2) |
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
  disorder stays within L gives byte-identical bundles (property test P4-c).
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
3. Publish the latest revision of every incident made dirty in *e* (Medium or higher) and await the
   confirms.
4. Append `published{incident, revision, severity}` records and a `commit{e}` record to the signal
   log. This write does not need its own `fsync`: if it is lost, recovery republishes, which upserts.
5. Call `source.commit(last token of e)`.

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
- **Segments:** a segment closes at 64 MiB or 1 h. A segment is deleted when it is older than
  `max_incident_lifetime + reorder.lateness + 10 min`. `wal.max_bytes` (default 4 GiB) forces early
  deletion, with a warning and a metric.
- **Recovery:**
  1. Read the segments in order.
  2. Ignore anything after the last `commit` record; that is a torn tail.
  3. Replay the signals through the reorder buffer and the stateful thread, with publishing
     suppressed for `(incident, revision)` pairs already recorded.
  4. Publish what differs.
  5. Then mark ready and start the source.
- **Security:** event content at rest (ADR 0009 §3). The directory is created `0700`. The volume is
  mounted only into the pipeline. The log is never read by anything else.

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
`Signal.decoded`, and predicates with `on: [original, decoded]` use it once it exists.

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
- Enrichment: `criticality` comes from an **inventory** file (host key → tier; user key → tier and
  service-account flag). It is loaded at start and reloaded on change. A bad file keeps the previous
  snapshot and sets a metric. Unknown keys get `Unknown`. The inventory is organisation knowledge,
  not a label (open question 11 covers its source).
- Entity IDs are interned as `u128`, from the UUID, inside the state maps.

#### 4.4 S0 fingerprinting (`sentinel-fingerprint`, pure)

**Rule format** (YAML; owned by `detection-engineer`; one rule per file under
`fingerprints/rules/<layer>/<id>.yaml`; library pinned to ATT&CK v20.1 and ATLAS 2026.11 in
`fingerprints/README.md`):

```yaml
id: fp-cred-lsass-dump             # ^fp-[a-z0-9]+(-[a-z0-9]+)*$, stable forever
version: 1                         # integer; bump on ANY logic change (finding IDs include it)
layer: behavioural                 # atomic | behavioural | sequence | statistical
title: LSASS memory dumped         # trusted text; may reach OpenCTI
description: Process opened lsass.exe with full access rights.
attack:                            # ≥ 1; sub-techniques where they exist (detection-engineering.md)
  - technique: T1003.001
    tactic: TA0006
confidence: 80                     # 0..=100, base confidence
severity_floor: high               # informational | low | medium | high | critical (critical = Critical floor, ADR 0008)
references: ["https://attack.mitre.org/techniques/T1003/001/"]
match:                             # behavioural only
  class: process_activity          # OCSF class name → class_uid (1007)
  activity: [open]                 # OCSF activity names for that class
  all:
    - { field: process.file.name, op: equals_ci, value: lsass.exe }
    - { field: actual_permissions, op: mask_any, value: 0x1010 }
  none:
    - { field: actor.process.file.name, op: in_ci, value: [allowed-backup-agent.exe] }
step_only: false                   # true: feeds sequences, makes no finding alone
```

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
  ```yaml
  atomic: { fields: [dst_endpoint.ip], indicator_types: [ipv4-addr] }
  ```
  - It matches field values against the intel snapshot. The snapshot is STIX 2.1 `indicator`
    objects with simple equality patterns, loaded from `intel.path` (NDJSON). Values are compared
    after `normalise_key`.
  - A hit sets `osint[].uid` = the indicator ID, and the bundle carries that indicator (closure:
    `finding_intel_unresolved`).
  - The snapshot reloads on change and swaps an `Arc` atomically. A bad file keeps the previous
    snapshot. v1 uses a `HashMap`; plan 0004 item 2 adds the xor filter and Aho-Corasick.
- **`sequence`:**
  ```yaml
  sequence:
    key: device.hostname            # observable name whose entity must be shared by every step
    window: 15m                     # event time, first step → last step
    order: strict                   # strict | any
    steps: [ { ref: fp-auth-network-logon-service-account }, { ref: fp-smb-admin-share }, { ref: fp-service-install-remote } ]
  ```
  Steps reference behavioural rules by ID, and those may be `step_only`. A sequence must use the same
  key entity for every step. The loader rejects any cycle or unknown `ref`.
- **`statistical`:** the format is defined (built-in `feature` name, `threshold`). The loader rejects
  `severity_floor: critical` for this layer (advisory only, detection-engineering.md). The evaluator
  is plan 0004 item 6; until then, loading such a rule is a load error ("layer not implemented").
- **Loading:**
  - At start, from `fingerprints/rules/**`. Any invalid rule refuses start. Running without a
    Critical rule would be silent, so a bad rule set stops the service.
  - `sentineld check-rules` runs the same loader in CI.
  - IDs are unique, versions are positive, and techniques and tactics parse as `TechniqueId` and
    `TacticId`. Existence in the pinned ATT&CK and ATLAS releases is checked by `verify.sh` (a new
    `fingerprints` gate), never at runtime.
- **Version discipline:** `fingerprints/fingerprints.lock` lists `id, version, sha256 of the
  canonicalised rule`. The `verify.sh` gate fails if a rule's hash changes and its version does not.
- **Coverage stays outside the runtime.** The true-positive and true-negative scenario links live in
  `fingerprints/coverage.yaml`, read only by `verify.sh` and `detection-auditor`. Runtime rule files
  must not name scenarios (evals.md: no labels or revealing scenario names in fingerprints).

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

**Memory bounds** (each has a test that inserts 10M distinct keys and asserts the cap; performance.md):

| Structure | Default cap | Eviction |
|---|---|---|
| sequence keys per rule | 1M | oldest last-seen |
| step matches per key per step | 8 | oldest |
| reorder buffer | 100k signals | early release |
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
  (seed time, seed ID). The absorbed incident is published one last time with `correlation_uid` =
  the survivor, its own members, and its severity (ADR 0009 §8).
- **Grow:** adding a finding adds its events, and the entities and indicators they reference. The
  incident is marked dirty.
- **Seal:** an incident is sealed when any of these happens:
  - no member arrives within `incident.idle_timeout` (1 h event time);
  - its age passes `incident.max_lifetime` (24 h);
  - the next member would push it over `bundle.max_bytes`. The size is estimated from cached
    serialised member lengths. A sealed oversize incident gets a successor that carries
    `correlation_uid` = the root.

  A sealed incident leaves state after its last publish is confirmed. Its status stays New (1).
  Sealing is not closing: closing needs two keys (ADR 0008, plan 0004 item 5).
- **Determinism:** all maps iterated for output are `BTreeMap`s or are sorted before output. No
  `HashMap` iteration order leaks into bundles.

#### 4.6 Scoring and triage (`sentinel-core::score`, pure)
`score(evidence: &Evidence, previous: Option<SentinelSeverityId>, s1: Option<&S1Output>) -> Scored { severity, confidence, reasons: NonEmpty<NonEmptyString> }`

- **Evidence** is a *set*: member findings (floor, confidence, layer, techniques, tactics), entity
  criticality, osint hits and sequence hits. The score is a function of the set, never of arrival
  order.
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
  - result ≥ `previous` (the last published severity, kept in state and in the signal log);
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
  - `correlation_uid` when it is merged or a successor;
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
- member IDs (`evt--`, `ent--`, `fnd--`).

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

The reason text comes from typed errors whose `Display` names kinds, field paths, sizes and IDs.
A test feeds records carrying a marker string in every field and asserts that the marker never
appears in any reason, log line, metric label or `Debug` output.

#### 5.2 Fail open, never silent
| Failure | Result |
|---|---|
| Normaliser or S0 panic on a record | `catch_unwind` per record (release keeps `panic = "unwind"`). The record is dead-lettered as `internal_error`. Findings already produced for it continue, with the reason "S0 fault after <n> rules". |
| S1 error or timeout | S0 severity, plus a reason |
| Sequence or correlator panic on a signal | `catch_unwind` per signal. Mutations are compute-then-apply, so state stays consistent. The signal's own findings are published as a standalone incident at rule severity with the reason "correlation fault". |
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
- **File:** `sentineld --config <path>` (YAML). Sections: `source`, `batch`, `commit`, `reorder`,
  `sequence`, `correlation`, `incident`, `bundle`, `wal`, `intel`, `inventory`, `fingerprints`,
  `http`, `readiness`, `shutdown`, `opensearch` (path to `siem/config/opensearch.yaml`, which gains
  `cursor_field` and `settle_lag`). An example ships as `crates/sentineld/sentineld.example.yaml`.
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
4. The final epoch commits (log `fsync`, publishes and confirms, ack or checkpoint).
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
| Sequence and correlation per signal | criterion in `sentinel-fingerprint` and `sentinel-correlate`, recorded as a baseline (no ADR budget yet) | 100k open incidents, 1M sequence keys |
| Atomic ≤ 2 µs/event at 1M indicators (plan 0004 item 2) | criterion in `sentinel-fingerprint` | 1M indicators |
| Memory caps | 10M-key tests per structure (§4.4) | synthetic keys |

Time to detect (event time to confirmed publish) is reported by the end-to-end test and tracked
(plan 0003 §3a). It is not gated until the runtime is stable.

### 8. Testing

#### 8.1 Unit and property tests, per stage
- `classify`: every header and size case.
- `decode`: the marker test.
- Accessor table: every (class, path) round trip. The exhaustiveness test fails when a class has no
  table.
- Loader:
  - every invalid-rule class is a load error: unknown field, operator/type mismatch, unknown `ref`,
    cycle, critical statistical rule, duplicate ID, bad technique;
  - property test: a random valid rule round-trips through `load → canonicalise`.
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
  - `c`: output is byte-identical for permutations within L;
  - `d`: merge picks the earliest seed;
  - `e`: hub entities never join;
  - `f`: origins never mix;
  - `g`: rollover keeps every member across the successor bundles.
- Score: property test over evidence sets E ⊆ E′ ⇒ `score(E) ≤ score(E′)`. Score ≥ every member
  floor, and ≥ `previous`.
- Reasons never empty (`NonEmpty` by type). A Critical floor always gives Critical.

#### 8.2 End to end, in memory (`crates/sentinel-pipeline/tests/e2e_synthetic.rs`)
1. For every scenario directory under `siem/incoming/synthetic/scenarios/`, feed **only**
   `raw.ndjson` through `MemorySource`. Intel is subject to open question 2.
2. Run the full pipeline with the real `fingerprints/rules`.
3. Collect the `IncidentMessage`s from `MemorySink`.
4. Write `predictions.ndjson` to a temp directory.
5. Call `sentinel_eval::score::{load_scenarios, load_predictions, score}`. The library is a
   dev-dependency only.
6. Assert the gates: Critical recall 1.0, completeness, integrity 0, benign leakage 0.

Variants of the same run:
- shuffled input within L;
- every record duplicated;
- a crash at each commit step via `fail_commit_at`, then restart from the signal log.

Each variant must give identical final bundles. `sentineld replay --dry-run <raw.ndjson> --out
<predictions.ndjson>` runs the same code from the command line for `/replay` and `/eval-detections`.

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
agent network.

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
| `tokio` | 1.x (repo has 1.54.1) | pipeline, bus, ingest, sentineld | Runtime, bounded `mpsc`, `time`, `signal`, `net`, `sync` | moves to workspace |
| `lapin` | 4 (repo) | bus | AMQP 0-9-1 with confirms. Enable its rustls TLS feature; check its default features. | moves to workspace |
| `opensearch` | 2.4 (repo) | ingest | Official client, rustls | existing |
| `tracing` | 0.1 (repo has 0.1.44) | all I/O crates | Structured logging | moves to workspace |
| `tracing-subscriber` | 0.3 (`fmt`, `json`, `env-filter`) | sentineld | JSON log output | **new** |
| `prometheus-client` | 0.26 (0.26.0 verified on crates.io) | pipeline | Metrics registry and text encoding; small dependency set | **new** |
| `hyper` 1, `hyper-util`, `http-body-util` | 1.x / 0.1 | sentineld | `/healthz`, `/readyz`, `/metrics`. `hyper` is already in the graph through `opensearch`'s HTTP stack; confirm with `cargo tree -i hyper`. | **new direct** |
| `regex` | 1.x | fingerprint | Linear-time regex (performance.md) | **new** |
| `aho-corasick` | 1.x | fingerprint | Multi-literal `contains` per field | **new** |
| YAML parser (decision 1) | — | fingerprint, sentineld | Rule files and service config. Not `serde_yaml` (deprecated upstream). Not `serde_yml` (RUSTSEC-2025-0068). | **new** |
| `futures-util` | 0.3 | bus | `StreamExt` for the lapin consumer. Already transitive; confirm with `cargo tree -i futures-util`. | **new direct** |
| `anyhow` | 1.x | sentineld only | Top-level errors (rust.md) | **new** |
| `clap` | 4.5 (in sentinel-eval) | sentineld | CLI | moves to workspace |
| `criterion` | 0.x (dev) | benches | Regression benches | **new (dev)** |
| `proptest`, `jsonschema` | workspace | tests | Already pinned | existing |
| `sentinel-eval` | path (dev) | pipeline e2e test | Scoring as a library | internal |

Deliberately avoided:
- `tokio-util`: use `watch` instead.
- `rand`/`fastrand`: `RandomState` gives jitter.
- `rayon`: use dedicated threads.
- `xorf`: plan 0004 item 2, if benchmarks need it.
- `ort`: plan 0004 item 9.
- An OpenTelemetry SDK, `axum`, `toml` and a database.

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
| **P0** Fingerprint library bootstrap | detection-engineer | `fingerprints/README.md` (format from §4.4; pins ATT&CK v20.1 and ATLAS 2026.11), `fingerprints/rules/**` for the reference scenario's four analytics plus the sequence's step rules, `fingerprints/coverage.yaml`, `fingerprints/fingerprints.lock` | The P2 loader accepts every rule (once P2 lands). Until then, rules validate against `fingerprints/rule.schema.json`, which P0 writes, in a new `fingerprints` gate in `scripts/verify.sh`; the lead adds the gate, since `scripts/` is outside detection-engineer's scope. Every technique checked with `/attack-lookup`. | none (parallel with 0006) |
| **P1** Pipeline skeleton | rust-pipeline-engineer | new `crates/sentinel-pipeline`: `Source`/`Sink` traits, `MemorySource`/`MemorySink`, batcher, worker pool, in-order merge, commit controller (no log yet), `classify`, `Normalise` adapter, `DeadLetterKind`, config structs, metrics registry, health state; workspace deps (`tokio`, `tracing` move). The lead adds the new crates to `performance.md`'s path list. | (a) every input record is committed exactly once *after* the sink confirms, or dead-lettered; (b) a slow sink blocks the source, with memory flat over 1M records; (c) the no-unbounded-channel lint; (d) the dead-letter marker test; (e) a caught panic in the normaliser becomes `internal_error` | none |
| **P2** S0 atomic and behavioural | rust-pipeline-engineer (+ detection-engineer reviews semantics) | new `crates/sentinel-fingerprint`: rule model, loader, compiler, accessor table, behavioural evaluator, atomic matcher with intel snapshot; worker integration in `sentinel-pipeline` | §8.1 loader and operator tests; every P0 rule loads; on the reference raw records, the expected behavioural and atomic hits appear and benign look-alikes produce none; criterion baseline; `s0_latency` p99 ≤ 50 µs | P1 (worker hook); P0 for real rules (synthetic test rules until then) |
| **P3** Sequence engine | rust-pipeline-engineer | `sentinel-fingerprint::sequence` | §8.1 P3-a…e, including 10M keys | P2 |
| **P4** Entities, correlation, scoring, bundle | rust-pipeline-engineer | new `crates/sentinel-correlate` (entities, reorder, correlator, S1 trait with `NoS1`); `sentinel-core::score`; `sentinel-core::udm::build` | §8.1 P4-a…g; score monotonicity proptest; `build` closure proptest; `check_integrity` empty on all outputs | P1 (types); P3 for sequence findings |
| **P5** End to end in memory and `replay` | rust-pipeline-engineer | stateful-thread driver in `sentinel-pipeline`; `tests/e2e_synthetic.rs`; `tests/no_ground_truth.rs`; minimal `crates/sentineld` with `replay --dry-run` and `check-rules` | §8.2: `sentinel-eval` gates pass on all of `siem/incoming/synthetic/scenarios`, including the shuffle and duplicate variants; the separation test | P0, P2, P3, P4; decision on open question 2 |
| **P6a** Contract: dead-letter publishing | rust-pipeline-engineer + opencti-integrator (Python mirror), via `/contract-change` | `schemas/bus-topology.v2.json` (`pipeline` publish on `sentinel.raw.dlx`; `dead_letter_headers`), `crates/sentinel-bus` constants and tests, `packages/sentinel-udm` bus constants and tests | Both mirrors' topology tests assert the new constants; a one-sided change fails | none |
| **P6b** AMQP source and sink | rust-pipeline-engineer | `crates/sentinel-bus`: `AmqpSource`, `AmqpSink` (confirms, `mandatory`, dead-letter publish, reconnect, backoff, generations, suspect isolation) | Unit: generation-stale acks are skipped, backoff bounds, header building. IT-1…IT-5 (`#[ignore]`) once the compose file exists. | P1, P6a |
| **P7** Signal log and recovery | rust-pipeline-engineer | `sentinel-pipeline::wal`; commit-protocol step 1; recovery on start | Crash at each commit step via `fail_commit_at` → restart → identical final bundles and no lost member; torn-tail test; retention and byte-cap tests; directory mode `0700` | P4, P5 |
| **P8** Service binary | rust-pipeline-engineer | `crates/sentineld`: `run`, config file and env, `Secret`, TLS policy, HTTP endpoint, `tracing-subscriber`, signals, shutdown, `check-config`; `sentineld.example.yaml` | Config: insecure transport refused without the dev flag; `Debug` redacts; secret keys in the file rejected. Shutdown: SIGTERM mid-stream commits the last epoch within the deadline (`MemorySource`). HTTP: the `/readyz` transitions; requests over 8 KiB refused. The log marker test. | P1, P5; P6b and P9 for the `run` sources |
| **P9** OpenSearch source | rust-pipeline-engineer (lead edits `siem/config/`) | `crates/sentinel-ingest`: `OpenSearchSource`, checkpoint file; `siem/config/opensearch.yaml` gains `cursor_field` and `settle_lag`, and its sort moves to the ingest-time cursor | Unit: query JSON built with `json!` (golden); checkpoint atomic write; PIT-expiry classification. IT-6, IT-7. | P1 |
| **P10** Plan 0006 integration | rust-pipeline-engineer; detection-engineer for new rules | accessor entries for the new classes, entity mappings for the new observable types, adapter update; rules for the new sources | Every plan 0006 vector flows through the pipeline: each observable maps to an entity; the e2e gates still pass; new rules have TP and TN coverage | **plan 0006 C**, P2, P4 |
| **P11** Budgets and docs | rust-pipeline-engineer (benches); architect (docs) | `benches/throughput.rs`, `s0_latency.rs` baselines; `docs/architecture.md` updated to what exists; this plan's Status | ≥ 100k events/s per core class and S0 p99 ≤ 50 µs on the agreed hardware (open question 13) | P5, P8 |

**Parallelism:**
- P0, P1 and P6a start at once, in parallel with plan 0006.
- P2 → P3 → P4 is the critical path.
- P9 needs only P1.
- P7 and P8 follow P5.
- Only P10 waits for plan 0006.

## Review gates
| Phase | contract-guardian | detection-auditor | security-reviewer |
|---|---|---|---|
| P0 | — | yes: format, coverage, look-alikes | — |
| P1 | — | — | yes: dead-letter text, channel bounds |
| P2 | — | yes: semantics, eval diff | yes: `regex` limits, YAML crate, intel loading |
| P3, P4 | yes: bundle shape, `correlation_uid` use | yes: eval diff; Critical recall | — |
| P5 | yes: emitted `IncidentMessage`s validate | yes: runs `/eval-detections` and owns the verdict | yes: separation test |
| P6a | **yes** | — | yes: broker permissions |
| P6b, P9 | yes: headers and topology | — | yes: TLS, credentials, timeouts, query building |
| P7 | — | — | yes: event content at rest, retention, file mode |
| P8 | — | — | yes: secrets, TLS policy, HTTP surface, logs |
| P10 | yes | yes | — |

## Gates (every phase)
`scripts/verify.sh` green: fmt, clippy `-D warnings`, tests, data, and the new `fingerprints` gate.
From P5 on, the `sentinel-eval` gates also apply on all synthetic scenarios:
- Critical recall 1.0;
- completeness;
- integrity 0;
- benign leakage 0;
- High precision ≥ the develop baseline.

Hot-path benchmarks must not regress by more than 10%, and `cargo audit` must be clean for new
dependencies.

## Open questions and decisions needed
1. **YAML crate** (fingerprints and config). `serde_yaml` is deprecated upstream, and `serde_yml`
   has RUSTSEC-2025-0068. Candidates:
   - `serde_yaml_ng` 0.10: a small dependency set, but it builds on `unsafe-libyaml`, which the
     advisory lists as unmaintained;
   - `serde-saphyr`: pure Rust, still at 1.0 release candidates.

   The input is trusted repository files, not event content, which lowers the risk. The alternative
   is to change the rule format to JSON (no new dependency) and amend `detection-engineering.md`.
   Owner: the user, with security-reviewer.
2. **Scenario `indicators.ndjson` as intel input.** `security.md` lists planted indicators as label
   material. But the atomic layer needs intel, and the reference incident's C2 step depends on it.
   - Option a: treat a scenario's indicators as the organisation's prior intel (as if pulled from
     OpenCTI) and feed them to the pipeline.
   - Option b: author a separate, non-label intel fixture.
   - Option c: accept that atomic-layer steps are tested only in unit tests.

   Owner: the user, with detection-auditor.
3. **Bundle `revision` field.** Should an optional `revision` (member-finding count, monotone and
   deterministic) be added to `IncidentBundle`, so consumers can keep the newest and ignore stale
   redeliveries? Monotone growth makes it optional. Severity overwrite in OpenCTI upserts is the
   case it protects. It is additive, so the `udm_version` is unchanged. Owner: contract-guardian.
4. **Merge semantics for published incidents** (ADR 0009 §8). Republish the absorbed incident with
   `correlation_uid`, or stop publishing it silently? The design republishes.
5. **Oversize incidents:** rollover (designed) vs claim-check storage (ADR 0003 mentions both).
6. **`reorder.lateness` default** of 2 s, which is added Critical latency, versus a smaller value.
   Should Critical-floor signals bypass the buffer, giving up determinism for that incident?
7. **One replica:** is it acceptable for v1 deployments? Does RabbitMQ allow an exclusive consumer on
   the quorum queue in our version (IT-3)?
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
    architect design task under `/local-stack`.
13. **Benchmark hardware class** for the ADR 0008 numbers.

## Status
Proposed, 2026-12-03. No phase has started. ADR 0009 is Proposed alongside this plan.
