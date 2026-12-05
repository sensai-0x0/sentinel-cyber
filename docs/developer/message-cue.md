# The message queue (the bus), in simple form

- Status: a plain guide to what exists on develop on 2026-12-05. It changes no design and no contract.
- Source of truth: `schemas/bus-topology.v2.json`. If this guide and that file disagree, the file wins.
- Terms: **the bus** is Sentinel's RabbitMQ setup (vhost `sentinel`, its exchanges and queues). A
  **bus stage** is one hop between two services. **Dead-letter stage** and **pipeline step** are
  different things, named below where they appear.

## 1. In one paragraph

Services never call each other. They hand work over through the bus, and RabbitMQ is the only
component that more than one service can reach (ADR 0005). There are three bus stages, in order:
**raw** (the simulator hands log records to the pipeline), **incidents** (the pipeline hands incident
bundles to the analysis service) and **analysed** (the analysis service hands analysed bundles to the
OpenCTI connector). By design, every hand-off is durable (messages survive a broker restart),
at-least-once (a message may arrive twice, but is not lost while the queue holds it) and consumed
idempotently (a second copy changes nothing, because every ID is deterministic). Today only the
simulator's publisher talks to a broker; no consumer exists yet (section 7).

## 2. The diagram

```
PUBLISHER   routing key            EXCHANGE (topic)     binding            QUEUE (quorum)               CONSUMER
simulator ─ raw.<source_type> ───► sentinel.raw ─────── raw.# ──────────► sentinel.raw.normalise ─────► pipeline
                                                                                 │                         │
                                   sentinel.raw.dlx (fanout) ◄──── broker ───────┘                         │
                                          │                  ◄──── pipeline's own, typed ──────────────────┘
                                          ▼
                                   sentinel.raw.dead (read by humans)

pipeline ── incident.<severity> ─► sentinel.incidents ─ incident.* ─────► sentinel.incidents.analysis ─► analysis
                                   sentinel.incidents.dlx (fanout) ──► sentinel.incidents.dead

analysis ── incident.<severity> ─► sentinel.analysed ── incident.high ──► sentinel.analysed.opencti ───► connector ─► OpenCTI
                                                        incident.critical
                                   sentinel.analysed.dlx (fanout) ───► sentinel.analysed.dead
```

Each work queue names its bus stage's dead-letter exchange. The broker moves a message there when the
queue gives up on it (section 5). Each dead-letter exchange feeds one dead queue, which only people read.
`sentinel.raw.dlx` gets dead letters two ways: the broker moves them there, or the pipeline publishes
them itself with typed headers.

## 3. The three bus stages

| Bus stage | Exchange | Routing key | Payload | Publisher (broker user) | Queue (binding) | Consumer |
|---|---|---|---|---|---|---|
| raw | `sentinel.raw` | `raw.<source_type>` | `RawRecord`, one source-native log record | `simulator` | `sentinel.raw.normalise` (`raw.#`) | `pipeline` |
| incidents | `sentinel.incidents` | `incident.medium`, `incident.high`, `incident.critical` | `IncidentMessage`, type `incident.correlated.v2` | `pipeline` | `sentinel.incidents.analysis` (`incident.*`) | `analysis` |
| analysed | `sentinel.analysed` | `incident.medium`, `incident.high`, `incident.critical` | `IncidentMessage`, type `incident.analysed.v2` | `analysis` | `sentinel.analysed.opencti` (`incident.high`, `incident.critical`) | `connector` |

- Low, Informational, Unknown and Other incidents get no routing key, so they are never published.
- Medium goes to the analysis service, so an analyst can raise it.
- On `sentinel.analysed`, only High and Critical have a queue. That is how invariant 2 ("only `high`
  and `critical` reach OpenCTI") is built into the bus.
- Production reads OpenSearch instead of `sentinel.raw`. Both inputs run the same pipeline code
  through one `Source` trait (ADR 0005).

## 4. One message, end to end

Take one log record from the simulator to the pipeline. This is the design; section 7 says which
parts run today. Steps 1, 2 and 4 are built in the simulator's publisher, except the `traceparent`
header (step 2) and the `message_id` (step 3). Step 5 is broker configuration, which is declared in
code but deployed nowhere. Steps 6 to 8 need an AMQP consumer, and none exists: there is no AMQP code in `crates/`
and no signal log yet. `classify`, suspect isolation and the epoch commit exist in
`crates/sentinel-pipeline`, but run only against the in-memory source and sink.

1. **Envelope.** The record is wrapped in a CloudEvents 1.0 event, structured mode: the whole event is
   the JSON body. Its `id` is a deterministic log ID (`log--…`), derived from the index and document
   ID, so the same record always gets the same `id`.
2. **Properties and headers.** AMQP `content_type` is exactly
   `application/cloudevents+json; charset=utf-8`. Header `x-udm-version` is `"2"`. A W3C
   `traceparent` (and optional `tracestate`) carries the trace.
3. **Message ID.** The design sets AMQP `message_id` to the CloudEvents `id` (ADR 0002 amendment;
   plan 0007 §3.6). Consumers deduplicate on that ID, so a redelivery upserts instead of duplicating.
   Not built: no publisher sets it and no consumer reads it (section 7, "Found while writing").
4. **Persistent publish with confirms.** The message is published with persistent delivery mode and
   `mandatory = true`. The publisher waits for the broker's confirm. A nack, a returned (unroutable)
   message or a confirm timeout counts as a failure and is retried with backoff. (On
   `sentinel.analysed`, Medium has no queue, so this rule needs a carve-out there; see section 7.)
5. **Queue.** The topic exchange routes `raw.<source_type>` to `sentinel.raw.normalise` (binding
   `raw.#`). Every queue is a durable quorum queue, so it is replicated and survives a restart.
6. **Prefetch.** A consumer holds at most *prefetch* unacked messages. When it holds that many, the
   broker stops sending: this is back-pressure, not loss. The Python constant is 32
   (`sentinel_udm.bus.PREFETCH_COUNT`); plan 0007 §2.2 sets 4096 as the planned pipeline default.
7. **Check before parse.** The consumer checks size, content type, `x-udm-version` and the routing
   key before it parses the body. A failure becomes a typed dead letter, never a guess.
8. **Manual ack, after the output is confirmed.** The consumer acks only when its own output is safe:
   its outgoing messages (or its dead letters) are confirmed by the broker. The pipeline does this
   per epoch, with one `basic.ack` (`multiple = true`) after the signal log is synced and every
   publish is confirmed (ADR 0009 §2). If it crashes first, the broker redelivers and the same IDs
   upsert.

## 5. When things go wrong

This is the design. Section 7 says which parts run today.

| What goes wrong | What happens |
|---|---|
| A consumer crashes before it acks | The broker redelivers the message. Deterministic IDs make the repeat an upsert. |
| A message keeps coming back | Each queue has `x-delivery-limit` 5. Past that limit, the broker dead-letters it to the bus stage's dead-letter exchange and adds an `x-death` header. The pipeline spots the last delivery and processes that record alone ("suspect"), so one bad record cannot sink a batch. |
| The pipeline cannot process a record | It publishes its own dead letter to `sentinel.raw.dlx`, with the original body and typed headers, waits for the confirm, then acks the original (ADR 0009 §6). |
| The connector refuses a message | Admission either admits a message or refuses it as permanent; the connector then rejects it without requeue, so the broker dead-letters it to `sentinel.analysed.dlx`. A retryable class (nack with requeue, with backoff) is defined for the consumer, but admission never returns it. |
| A publish finds no queue | `mandatory = true` returns it. That is a failure and is retried; nothing upstream is acked. Exception: Medium on `sentinel.analysed` has no queue by design, so retrying it would loop forever (section 7, "Found while writing"). |
| The broker is down | Publishers retry with backoff (the simulator gives up after its retry limit and reports an error). Consumers reconnect; unacked messages return to the queue. |
| OpenCTI is down | The connector does not ack. Messages wait in `sentinel.analysed.opencti`, which is durable. |

**The dead-letter headers.** When the pipeline writes a dead letter itself, it sets three headers:

| Header | Value |
|---|---|
| `x-sentinel-dead-letter-kind` | One of `unsupported`, `unsupported_version`, `malformed`, `oversized`, `poison`, `internal_error`, `unpublishable` |
| `x-sentinel-dead-letter-reason` | `<kind>: <text>`, at most 256 bytes. It names kinds, field paths, sizes and IDs. It never echoes the body or a header value. |
| `x-sentinel-dead-letter-stage` | The pipeline step that refused the record: `classify`, `normalise` or `worker` (not a bus stage) |

**The trust rule, simply.** Anyone who can publish can put any header on a message, and the broker
keeps every header when it dead-letters a message. So these three headers are trusted only when both
hold:

- the message has **no** `x-death` header (the broker did not dead-letter it), and
- its AMQP `user_id` is exactly `pipeline` (RabbitMQ checks `user_id` against the connection's user).

On any other message they are untrusted data. The rule holds only while no user on the vhost has the
`impersonator` tag, and while the pipeline's broker user is named exactly `pipeline`.

**Never silently drop a Critical (invariant 1).**

- Every severity at High or above has a routing key and a queue to OpenCTI; a test proves it.
- If a step fails inside a service, the incident goes on at its rule severity, with a triage reason
  that says why (`security.md`, "Failure posture").
- Admission lets a High or Critical bundle with integrity problems through, with the problems as
  warnings. It does not drop it.
- A dead letter is never silent: it waits in a dead queue for a person, with a typed reason when the
  pipeline wrote it.
- **Known gap.** Quorum queues dead-letter **at most once** by default: if the broker's move to the
  dead-letter exchange fails, that message is lost. Nothing sets the dead-letter strategy today.
  At-least-once dead-lettering by policy is a planned contract change, not built.

## 6. Who may do what

| Broker user | May publish to | May consume from |
|---|---|---|
| `simulator` | `sentinel.raw` | nothing |
| `pipeline` | `sentinel.incidents`, `sentinel.raw.dlx` | `sentinel.raw.normalise` |
| `analysis` | `sentinel.analysed` | `sentinel.incidents.analysis` |
| `connector` | nothing | `sentinel.analysed.opencti` |

- No service user has configure permission. Who declares the topology (broker definitions, a
  bootstrap user, or a passive check by each service) is still open: plan 0007 open question 9 and
  §2.2.
- The `sentinel` vhost is separate from OpenCTI's own vhost and users (ADR 0002).
- The pipeline is the only user that may publish to a dead-letter exchange, and only to
  `sentinel.raw.dlx`.
- In production there is no simulator and no `simulator` user, and no user may publish to
  `sentinel.raw` (ADR 0015 §10). Production input comes from OpenSearch.

## 7. What is built and what is not

**Built on develop.**

| Claim | Proof |
|---|---|
| The topology contract: vhost, content type, headers, queue defaults, dead-letter headers, bus stages, users | `schemas/bus-topology.v2.json:3-69` |
| Rust mirror of the topology, tested against the file | `crates/sentinel-bus/src/lib.rs:23-34`, `58-96`, `162-188`; tests `374-481` |
| Routing keys: `raw.<source_type>`, and `incident.<severity>` for Medium, High and Critical only | `crates/sentinel-bus/src/lib.rs:200-205`, `214-224`; test `610-626` |
| Queue arguments: quorum, the stage's dead-letter exchange, delivery limit 5 | `crates/sentinel-bus/src/lib.rs:256-276` |
| Topology declaration code. Nothing calls it yet: no test, no bootstrap, no `deploy/`. | `crates/sentinel-bus/src/lib.rs:282-361` |
| The dead-letter trust rule as a function, in both languages | `crates/sentinel-bus/src/lib.rs:148-150`; `packages/sentinel-udm/src/sentinel_udm/bus.py:148-155` |
| Python mirror, including `PREFETCH_COUNT` 32 | `packages/sentinel-udm/src/sentinel_udm/bus.py:13-27`, `65-106`, `159-167`; `packages/sentinel-udm/tests/test_bus.py` |
| CloudEvents envelopes and the AMQP encoding (content type, `x-udm-version`, `traceparent` header when present) | `packages/sentinel-udm/src/sentinel_udm/cloudevents.py:61-100`, `165-173` |
| Simulator publisher: persistent, contract content type and `x-udm-version`, publisher confirms, `mandatory`, bounded retries | `simulator/emitter/publishers/rabbitmq.py:29-36`, `62`, `76-104` |
| Deterministic `id` and validated routing key in the simulator envelope | `simulator/emitter/envelope.py:82-97`, `100-112` |
| Pipeline `Source` and `Sink` traits, in-memory source and sink, `classify`, suspect isolation, dead-letter kinds and the epoch commit, all in memory only | `crates/sentinel-pipeline/src/source.rs:68-96`, `sink.rs:68-87`, `memory.rs:68`, `memory.rs:351`, `classify.rs:103`, `dead_letter.rs:56`, `pipeline.rs:353` |
| Connector admission: admit, or refuse as permanent. `FailureClass.RETRYABLE` is defined for the consumer but never returned. | `threat-intel/connector/src/sentinel_cti/admission.py:20`, `58-62`, `111`, `114-147` |

**Not built.**

| Item | Where it is planned |
|---|---|
| `AmqpSource` and `AmqpSink`. `sentinel-bus` declares the topology but neither consumes nor publishes. | plan 0007 P6b |
| Any AMQP consumer. No code calls `basic_consume`. The only read is a `basic_get` in an opt-in simulator integration test, on a throwaway queue (`simulator/tests/test_rabbitmq.py:69`). | plan 0007 P6b; ADR 0004 |
| The analysis service's consumer and publisher. `runner.py` runs one analyst on one bundle; it has no bus code. | ADR 0004 (runtime planned). ADR 0015 names a branch, `feat/analysis-bus-poc`, that is not on develop. |
| The connector's consumer loop. `sentinel_cti` holds admission, client and settings only. | ADR 0002; `architecture.md` step 9. No plan names it yet. |
| The pipeline publishing its own dead letters. Until then the plan's fallback is reject without requeue plus a log line. | plan 0007 §3.6, P6b |
| Broker definitions (users, permission regexes) and a Compose stack. No `deploy/` directory exists. | plan 0007 open question 9; ADR 0015 §10 |
| Bounds on the dead queues (`max-length-bytes`, `drop-head`, TTL) with a depth alert | plan 0007 Status, P6b M3 |
| At-least-once dead-lettering. `queue_arguments` sets only queue type, dead-letter exchange and delivery limit. | A planned contract change (`docs/progress/2026-12-04.md`) |

**Found while writing this guide.**

- **`message_id` is contract drift.** ADR 0002's amendment lists "the CloudEvents `id` as
  `message_id`" among today's names in `bus-topology.v2.json`, but that file does not mention
  `message_id`. Nothing sets it: not the simulator (`simulator/emitter/publishers/rabbitmq.py:29-36`)
  and not the shared encoder (`AmqpMessage` and `encode`,
  `packages/sentinel-udm/src/sentinel_udm/cloudevents.py:103-109`, `165-173`). No consumer reads it
  yet. Fix it through `/contract-change`.
- The simulator sends `traceparent` only inside the CloudEvents body, not as a header
  (`simulator/emitter/envelope.py:95`; `simulator/tests/test_rabbitmq.py:77`). ADR 0005 says it
  travels in the headers.
- `incident.medium` has no queue on `sentinel.analysed`. A publisher that uses `mandatory = true`
  there gets every Medium back as unroutable, and a retry-every-return rule would loop forever. The
  analysis publisher is not designed yet, so this is an open question, not a bug.

## 8. The simple rules to remember

When you add a publisher or a consumer:

- **Use the constants.** Take names from `sentinel-bus` or `sentinel_udm.bus`, never from a string
  you typed. Change the topology only through `/contract-change`; both mirrors' tests fail on a
  one-sided change.
- **Send the contract envelope.** CloudEvents 1.0 structured mode, the exact content type, header
  `x-udm-version` `"2"`, and `traceparent` when you have one.
- **Use deterministic IDs.** CloudEvents `id` and AMQP `message_id` are the same Sentinel ID.
  Consumers upsert by it; a redelivery must change nothing. (`message_id` is not in the topology file
  or the encoder yet; see section 7.)
- **Publish safely.** Persistent, publisher confirms, `mandatory = true`. A nack, a return or a
  timeout is a failure: retry with backoff. The exception is a routing key that has no queue by
  design, such as Medium on `sentinel.analysed` (section 7).
- **Ack last.** Manual ack, only after your output or your dead letter is confirmed. Keep prefetch
  bounded.
- **Check before you parse.** Size, content type, version and routing key first. A failure is a typed
  dead letter whose reason never echoes content.
- **Never drop a High or Critical.** On failure, forward at rule severity and say why.
- **Stay in your lane.** Your broker user publishes and consumes only what `users` lists. Inbound
  `x-sentinel-*` and `x-death` headers are hostile data until the trust rule says otherwise.

## 9. Where the detail lives

- Topology: [`schemas/bus-topology.v2.json`](../../schemas/bus-topology.v2.json)
- Why RabbitMQ: [ADR 0002](../adr/0002-rabbitmq-message-bus.md)
- Services, networks and the message flow: [ADR 0005](../adr/0005-runtime-topology.md)
- Epoch commits (§2), dead letters with typed reasons (§6), upserts (§8):
  [ADR 0009](../adr/0009-pipeline-service-runtime.md)
- `AmqpSource` (§2.2), commit protocol (§3.3), publishing (§3.6), P6b carried items (Status):
  [plan 0007](../../plans/0007-rust-pipeline-service.md)
- A proposed shared Python bus adaptor (§5.1): [ML design guide](../design/ml-anomaly-pipeline.md)
- Broker connection flags: [flag reference](../reference/flags.md)
