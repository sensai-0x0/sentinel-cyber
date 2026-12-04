# ADR 0009: Pipeline service runtime: one staged process, epoch commits, a signal log

- Status: Accepted
- Date: 2026-12-03
- Context docs: ADR 0002 (RabbitMQ), ADR 0005 (runtime topology), ADR 0006 (canonical model),
  ADR 0008 (hybrid cascade), `plans/0007-rust-pipeline-service.md` (the design and work)
- Accepted as proposed. One addition was decided at acceptance: Critical signals bypass the reorder
  buffer (§4). Nothing in this ADR is built yet.

## Context
The Rust pipeline (`sentineld`) reads `sentinel.raw` (development, harness) or OpenSearch
(production), normalises, runs stage S0, correlates findings into incident bundles, scores them, and
publishes to `sentinel.incidents`. Several of its properties could reasonably be built another way,
and each choice constrains the others:

- **When is an input record "done"?** Delivery is at-least-once (ADR 0002, ADR 0005). Acking a record
  as soon as it is normalised loses it if the process crashes while the record only lives in sequence
  or correlation state. Acking only after an incident is published never happens for most records,
  because most records produce no finding.
- **Where does state live?** Sequence windows and open incidents span minutes to hours. ADR 0002
  rules out replay from the bus, and the production OpenSearch credentials are read-only.
- **Which order are events processed in?** Nothing guarantees order: AMQP redelivers, the simulator
  and SIEM shippers reorder, and parallel workers reorder again. Incident IDs are
  `incident:<seed finding>` (ADR 0003), so the incident ID depends on which finding is processed first.
- **How does the service scale?** Correlation joins findings that share entities across hosts and
  users, so state cannot simply be split across replicas that each consume part of a queue.
- **How are bad records dead-lettered?** If a record is rejected, the broker adds only `x-death`
  headers, so the typed reason (`unsupported`, `malformed`, `oversized`, ...) would be lost.

## Decision

### 1. One process, staged, with a stateless parallel part and one stateful thread
`sentineld` is one binary. Inside it, the stages run in this order:

```
Source ─► batcher ─► N workers (decode, size check, normalise, entities, S0 atomic + behavioural)
                         │  only events with at least one hit ("signals") continue
                         ▼
            in-order merge (by batch sequence) ─► stateful thread (reorder buffer, sequences,
            correlation, scoring, S1 hook, bundle building) ─► commit controller ─► Sink
```

- Per-event work is stateless and runs on N worker threads that share the compiled rules read-only.
  There are no locks on the per-event path.
- Stateful work (sequences, correlation) runs on **one** thread and sees only signals, which are
  orders of magnitude fewer than events. It needs no locks or sharding.
- Every hand-off is a bounded channel. A full channel blocks the sender, and the block reaches the
  source as back-pressure: AMQP prefetch stops filling, or the OpenSearch reader stops paging.
- Pure logic lives in I/O-free crates (`sentinel-core`, `sentinel-normalise`,
  `sentinel-fingerprint`, `sentinel-correlate`). The async runtime and network clients appear only
  in `sentinel-pipeline`, `sentinel-bus`, `sentinel-ingest` and `sentineld`.

Rejected alternatives:
- One task per stage with per-event messages: the channel overhead is too high for the S0 budget.
- Entity-sharded stateful workers: incidents cross shards, so the merge logic gets complex for
  volumes one thread can handle.

### 2. Epoch commits: ack and checkpoint only after the output is durable
Input is processed in **epochs**. An epoch closes after `commit.interval` (default 250 ms) or
`commit.max_records`, whichever comes first. It also closes at once when a provisional Critical is
produced (§4). An epoch commits in this order:

1. The epoch's signals are appended to the signal log and the log is `fsync`ed.
2. Dead letters from the epoch's records are published and confirmed.
3. Every incident that changed in the epoch and is Medium or higher is published once, at its latest
   revision. The pipeline waits for every publisher confirm.
4. Only then does the source commit. For AMQP this is one `basic.ack` with `multiple=true` up to the
   epoch's last delivery tag. For OpenSearch, the cursor is written to the checkpoint file
   atomically.

Epochs commit strictly in order. Processing of epoch *e+1* overlaps with the commit of epoch *e*.
A crash before step 4 redelivers or re-reads the epoch. Deterministic IDs make the repeated output
an upsert (invariant 6).

### 3. State is rebuilt from a local signal log, not stored in a database
The stateful thread is a deterministic function of its input sequence of signals plus the loaded
configuration. Its input is appended to a **signal log**: newline-delimited JSON segment files on a
volume that only the pipeline mounts. Recovery replays the log through the same code, with publishing
suppressed for revisions the log records as already published. It then republishes anything newer.

- The log holds signals only (events with hits, and their hits), not every event.
- **Pruned after commit.** After each commit, the log keeps only signals that live state still
  references: open incidents, sequence buffers and the reorder buffer.
  - A segment with no live signal is deleted.
  - A mostly dead segment has its live signals copied forward, and is then deleted.
  - A byte cap protects the disk. Going over it deletes the oldest segment early and records a metric
    and a warning.
  - Event content therefore stays at rest only while state needs it.
- **Encrypted host volume.** Deployment puts the log on an encrypted volume, for example dm-crypt or
  an encrypted cloud disk. The service does not encrypt the log itself. It refuses to start if the
  log directory is not mode `0700`.
- No new infrastructure: no state database, no broker streams. The OpenSearch checkpoint was already
  planned as a local file.
- The log holds event content, which is hostile and may contain PII. It is treated like OpenSearch
  data: pipeline volume only, never shared with the analysis or intel networks, never in git.

Rejected alternatives:
- In-memory state only: a crash silently loses in-window sequences, which can include a Critical
  (invariant 1).
- Holding acks until incidents close: this needs unbounded unacked messages, and quorum-queue
  consumer timeouts would fire.
- An external state store such as Redis or a database: it is new infrastructure that no ADR has
  accepted, and replay is enough.

### 4. Event time with bounded lateness; Critical bypasses the reorder buffer
- Windows (sequence windows, correlation windows, incident idle timeouts) use **event time**
  (`time` of the OCSF event), passed into the pure crates. The pure crates never read a clock.
- Before the stateful stage, a **reorder buffer** holds signals until the watermark passes them.
  The watermark is the maximum event time seen, minus `reorder.lateness` (default 2 s). The buffer
  releases signals in `(time, event uid)` order. Within the lateness bound, arrival order does not
  change the final output: the same incidents come out with the same IDs and byte-identical bundles.
- In live mode the watermark never advances past wall-clock now plus `max_future_skew`. A
  future-dated event, possibly crafted by an attacker, therefore cannot push every later event into
  "late".
- If the stream goes quiet for `reorder.idle_flush` of wall-clock time, the watermark advances to
  the maximum event time seen. Replays of past data still flush.
- **Late events** (older than the watermark) are processed immediately. Each one joins any open
  incident it matches and adds a triage reason saying it arrived late. A late event is never
  dropped.
- `reorder.lateness = 0` disables the buffer.

**Critical bypass.** A Critical does not wait for the watermark.

- **Candidates.** On arrival, a signal is a candidate if either:
  - it carries a finding whose floor is High or above;
  - or it matches the last step of a sequence rule.
- **Dry run.** For a candidate, the stateful thread runs sequences, correlation and scoring on a
  scratch overlay. The inputs are:
  - the current state, read only;
  - the buffered signals at or before the candidate's time;
  - the candidate.

  If the result is Critical, the overlay's incident is published at once as a **provisional
  revision**. The current epoch closes immediately so the publish is not delayed.
- **The main state is never changed by the dry run.** The signal stays in the reorder buffer and is
  processed in order when the watermark passes it.
- **The final bundle is the no-bypass bundle.** When the reordered context arrives, the incident is
  upserted under the same ID. That final revision is byte-identical to the one a run without the
  bypass would produce. Only the provisional revision is early.
- **The provisional revision is marked.** It carries one extra triage reason: "provisional:
  published before the reorder window closed". Final revisions do not carry it.
- **Severity stays monotone (invariant 5).** The provisional revision is Critical. The final
  revision contains the same Critical evidence, so it is Critical too, and the published-severity
  floor applies to every later revision.
- **Rare case: the final incident gets a different ID.** This happens when a finding with an earlier
  time, joining the same entities, arrives after the Critical but within the lateness bound, and
  becomes the seed. Then:
  - the provisional incident is republished once with OCSF `verdict_id` 10 (Duplicate) and
    `metadata.correlation_uid` set to the final incident's ID;
  - its members and severity are unchanged;
  - nothing is dropped, and the final bundle is still the no-bypass bundle.
- **Bounded.** The overlay copies only the incidents and sequence keys the candidate touches.
  Provisional records are kept until the watermark passes them, under a cap. When the cap is full,
  new candidates take the normal path: they are delayed by up to the lateness bound, never dropped.

### 5. One active replica: scale up, not out
Until the input is partitioned by entity (a new decision), exactly one `sentineld` consumes
`sentinel.raw.normalise` or reads a given set of OpenSearch indices. Throughput grows by adding
worker threads. A second replica would split correlation state and miss chains. The consumer
registers as exclusive where the broker allows it, so a second replica fails to start instead of
silently splitting the stream. Plan 0007 verifies broker support in an integration test.

### 6. The pipeline publishes its own dead letters, with typed reasons
A record that cannot be processed is published by the pipeline to the raw stage's dead-letter
exchange (`sentinel.raw.dlx`) with the original body and these headers:

- `x-sentinel-dead-letter-kind`, one of `unsupported`, `malformed`, `oversized`,
  `unsupported_version`, `poison` or `internal_error`;
- `x-sentinel-dead-letter-reason`, the content-free reason text;
- `x-sentinel-dead-letter-stage`.

Amendment (2026-12-04, plan 0007 P6a review): this header was named `x-sentinel-stage` until the plan 0007 P6a review (2026-12-04), which renamed
it before any producer existed, to match its siblings.

Amendment (2026-12-04, P1 security review): a seventh kind, `unpublishable`, is added. When the
sink refuses a dead letter permanently, the pipeline publishes a reduced dead letter of kind
`unpublishable` (reason `unpublishable: <original kind>`, the original stage and body kept), once.
If even that is refused, or the refused item is not a dead letter, the run stops with a fault and
commits nothing from that epoch on, so the broker redelivers. The decision above is otherwise
unchanged.

After the dead-letter publish is confirmed, the original is acked in the epoch commit. Records read
from OpenSearch are dead-lettered the same way.

The reason text never echoes record content: it names field paths, kinds, sizes and IDs only. That
rule is already true of `NormaliseError` and is tested.

This is an additive contract change to `schemas/bus-topology.v2.json`:
- the `pipeline` user gains publish on `sentinel.raw.dlx`;
- the dead-letter header names are added.

The change goes through `/contract-change`, with both mirrors updated in one commit.

### 7. OpenSearch tailing: one point-in-time per pass, cursor on ingest time
A point-in-time (PIT) is a snapshot, so it never shows documents indexed after it was opened. The
OpenSearch source works in passes:

1. Open a PIT.
2. Page with `search_after`, sorted on (cursor field, `_shard_doc`).
3. Close the PIT when the pass is exhausted.
4. Wait `poll_interval`, then open a new PIT.

The durable checkpoint is the cursor-field value of the last committed record. It does not include
`_shard_doc`, which is only valid within one PIT. A new pass queries `cursor >= checkpoint` and
re-reads the boundary records. Deterministic IDs make those duplicates harmless.

The cursor field is the **ingest time** (default `event.ingested`), not `@timestamp`. A document
that arrives late with an old `@timestamp` must still be read. Each pass reads only documents
ingested before now minus `settle_lag`, which leaves room for refresh intervals and shipper clock
skew. If an index has no ingest-time field, `@timestamp` with an overlap window is a configured
fallback. It is documented as lossy when ingest lag exceeds the overlap.

### 8. Incidents grow by upsert; publishing is coalesced per epoch
- An incident keeps its ID for life. Membership is append-only and severity never decreases
  (invariant 5). Every publish is the whole bundle, closed under reference (invariant 3), with the
  same CloudEvents `id` and AMQP `message_id`.
- Because membership and severity only grow, an older revision delivered after a newer one is a
  subset of it. Consumers that upsert by ID stay correct.
- An incident is published at most once per epoch. Medium, High and Critical incidents are
  published. Lower ones stay in state, unpublished, until evidence raises them.
- When one finding joins two open incidents, the incidents merge. The survivor is the incident with
  the earlier seed. The absorbed incident is republished once with:
  - `verdict_id` 10 (Duplicate);
  - `metadata.correlation_uid` set to the survivor's ID;
  - a triage reason.

  Its severity and members are unchanged. The superseded provisional incident in §4 uses the same
  marking.
- An incident whose serialised bundle would exceed `bundle.max_bytes` (default 6 MiB, below the
  connector's 8 MiB admission limit) is sealed. A successor incident continues it. Every bundle the
  successor publishes carries `metadata.correlation_uid` set to the root incident's ID and no
  Duplicate verdict. Each bundle stays closed under reference, and no member is dropped (ADR 0003).
- `verdict_id` and `metadata.correlation_uid` are already in the UDM v2 schema, so no contract
  change is needed for them.

## Consequences
- At-least-once holds end to end without an external store. The price is:
  - a local encrypted volume per pipeline;
  - an `fsync` per epoch;
  - log pruning after each commit;
  - a replay on start-up bounded by live state.
- **Final output is deterministic** regardless of arrival order within the lateness bound. This keeps
  golden tests and `sentinel-eval` scores reproducible.
- **A Critical is not delayed by the lateness bound.** Its provisional revision is published in the
  epoch it arrives in. The cost is a dry run per candidate signal, and in the rare case of §4 one
  extra incident marked Duplicate downstream.
- **Throughput is bounded by one replica:** one stateful thread over signals, plus N worker threads
  over events. Plan 0007 benchmarks both. Horizontal scale-out needs a future ADR, for example a
  consistent-hash exchange keyed by host.
- **Contract changes:**
  - additive: the dead-letter headers and permission above;
  - possible: a bundle `revision` field (plan 0007 open question 3).

  Both go through `contract-guardian`.
- **OpenSearch config moves.** The read settings move into `sentineld`'s JSON configuration, sorted
  on the ingest-time cursor. The lead converts or retires `siem/config/opensearch.yaml`.
- **Changing it.** Changing any default above (lateness, epoch interval, size cap, the bypass
  candidate filter) is a configuration change. Changing the mechanism is a new ADR.
