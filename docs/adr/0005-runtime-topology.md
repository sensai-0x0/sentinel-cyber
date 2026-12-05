# ADR 0005: Runtime topology: separate services, segmented networks, the broker as the only shared hop

- Status: Accepted
- Date: 2026-12-03
- Context docs: `docs/developer/emitter-structure.md`, ADR 0002 (RabbitMQ), ADR 0004 (analysis layer)

## Question
Is it optimal to separate analysis from emitting, with the two talking over a shared Docker network?

## Answer
**Separate them: yes. One shared flat network: no.** Split the system into four services and
give each one its own network. RabbitMQ is the only component on more than one network, and
the ground truth lives in a volume the agents never mount.

## Why separation is right
- **It mirrors production.** In a real deployment the emitter is the organisation and the SIEM.
  Sentinel doesn't control it, and only sees what arrives. Keeping the simulator outside the
  pipeline means the pipeline is tested the way it will run.
- **Independent scaling and failure.** The simulator can flood, pause or replay without taking
  analysis down; the Rust normaliser scales on queue depth; agent latency never back-pressures ingest.
- **Honest evaluation.** The analysis agents are the system under test. They must not be able to
  see the generator's state or labels, or the scores mean nothing.

## Why a single shared network is not optimal
On one flat network, every container can reach every other: the simulator can talk to
OpenCTI, the agents can reach the simulator's ground truth API or files, and a prompt-injected
agent has the same reach as the broker. That loses least privilege, and in a security
product that matters.

## Topology

```
          ┌──────────── net: emit ───────────┐
          │  simulator ──AMQP──►              │
          └───────────────────────┐          │
                                  ▼          │
   ┌──────────────── RabbitMQ (vhost sentinel) ────────────────┐
   │ sentinel.raw  ─► sentinel.incidents ─► sentinel.analysed  │   (+ DLX per stage)
   └───┬───────────────────▲──────┬───────────────▲─────┬──────┘
       │ net: pipeline     │      │ net: analysis │     │ net: intel
       ▼                   │      ▼               │     ▼
   Rust: normalise → fingerprint │  Python: agent network  Python: OpenCTI connector ──► OpenCTI
         → correlate → score ────┘  (egress proxy → LLM API)        (net: opencti, internal)
       │
       └─► OpenSearch (net: pipeline), the production input path and the event store

   Volume restricted_ground_truth: simulator (rw), harness (ro). Never mounted into analysis.
```

| Network | Members | `internal` | Notes |
|---|---|---|---|
| `emit` | simulator, rabbitmq | yes | Simulator's broker user can only publish to `sentinel.raw` |
| `pipeline` | rust services, rabbitmq, opensearch | yes | Normaliser consumes `sentinel.raw`, publishes `sentinel.incidents` |
| `analysis` | agent network, rabbitmq, egress-proxy | yes | The only internet path is an allowlisting proxy to the LLM API |
| `intel` | connector, rabbitmq, opencti | yes | Connector consumes `sentinel.analysed` |
| `opencti` | OpenCTI platform and its own dependencies | yes | Unchanged OpenCTI compose; its RabbitMQ vhost is separate from `sentinel` |
| `egress` | egress-proxy only | no | Allowlist: the LLM API host(s) |

Broker permissions per service (vhost `sentinel`) enforce the same boundaries at the
application layer: each user can publish or consume only its own exchanges and queues.

## Message flow and contracts
1. **Simulator → `sentinel.raw`** (routing key `raw.<source_type>`): CloudEvents 1.0 (AMQP binding),
   `data` = the source-native log record. W3C `traceparent` travels in the headers.
2. **Rust normaliser** consumes `sentinel.raw`, produces OCSF events, fingerprints and
   correlates them, and publishes incident bundles to **`sentinel.incidents`** (routing key
   `incident.<severity>`; medium is included so agents can escalate).
3. **Agent network** consumes `sentinel.incidents`, appends AnalysisNotes (raise-only), and
   publishes to **`sentinel.analysed`**.
4. **Connector** consumes `sentinel.analysed`, admits only high and critical, and publishes STIX to OpenCTI.

Every stage acks after its output is confirmed by the broker (at-least-once); every
consumer is idempotent (deterministic IDs).

## Two input paths, one normaliser
Production reads **OpenSearch** (point-in-time + `search_after`); development and the harness
read the **bus**. The normaliser takes input through one `Source` trait with two adapters
(`OpenSearchSource`, `AmqpSource`), so both paths run identical normalisation code. The
simulator can also bulk-index into OpenSearch, so integration tests cover the production path.

## Consequences
- Compose files define networks explicitly; no service uses the default network.
- Ground truth isolation is enforced three ways: volume mounts, broker permissions (labels never
  travel on the bus), and `.claude` permissions denying agents read access to
  `**/restricted_ground_truth/**`. A fourth, deterministic check: a test in the agent-network
  package fails if its code references ground-truth paths or the `Scenario` type.
- The same boundaries map onto Kubernetes namespaces and NetworkPolicies later.
- ADR 0002's topology grows from one exchange to three stage exchanges. The change lands with
  plan 0002.
