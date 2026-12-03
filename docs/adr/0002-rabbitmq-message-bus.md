# ADR 0002: RabbitMQ as the Rust → Python message bus

- Status: Accepted
- Date: 2026-12-03
- Supersedes: the "bus choice: Proposed" part of ADR 0001
- Amended by: ADR 0005 and ADR 0006. The exchange, routing keys and header names in the Decision
  below are the original v1 design. Today's names are in `schemas/bus-topology.v2.json`: stage exchanges
  `sentinel.raw`, `sentinel.incidents` and `sentinel.analysed`, the `x-udm-version` header, and the
  CloudEvents `id` as `message_id`. The reasoning in this ADR is unchanged.

## Context
The bus carries only the output of triage: High and Critical alerts. The high-velocity part
of the system is the OpenSearch read side. After triage the volume drops by orders of magnitude,
to tens or hundreds of messages a second at peak, not millions. The target users are small to
medium enterprises with lean operations teams.

Options considered: RabbitMQ, Kafka, NATS JetStream, Redis Streams.

## Decision
**RabbitMQ**, in a dedicated `sentinel` vhost, using:
- a durable **topic exchange** `sentinel.alerts` with routing keys `alert.high` / `alert.critical`
  (so Critical can get its own queue or consumer later without changing the producer);
- a **quorum queue** `sentinel.alerts.opencti` (replicated, durable) with `x-delivery-limit: 5`;
- a **dead-letter exchange/queue** for poison messages, inspected by humans;
- **publisher confirms** on the Rust side (`lapin`) and **manual acks after OpenCTI accepts the
  bundle** on the Python side (`pika`), giving at-least-once delivery; idempotent STIX IDs make
  redelivery harmless;
- the contract version in an `x-contract-version` header, `message_id` = `alert_id`.

The full topology is defined in `schemas/bus-topology.v2.json` (three stage exchanges since ADR 0005;
v1 had a single `sentinel.alerts` exchange) and both languages test against it.

## Why RabbitMQ
1. **It is already there.** OpenCTI requires RabbitMQ to run. Any SME running OpenCTI already
   operates a RabbitMQ broker, so this adds a vhost, not a new technology.
2. **It is the most widely deployed open-source broker in the SME segment.** Mature tooling,
   management UI, well understood by generalist ops staff, packaged everywhere.
3. **It fits the post-triage volume.** Kafka's partitioned-log strengths (replay at massive scale,
   stream processing) solve a problem we filter away before the bus. Its operational cost is
   not justified here.
4. **The features we need are built in:** DLX, delivery limits, per-message acks, quorum
   replication, TLS, per-vhost permissions.

## Consequences
- Use a separate vhost and user from OpenCTI's internal queues. Never publish into OpenCTI's
  vhost directly; the Python connector is the only path into OpenCTI.
- Replay of historic alerts comes from OpenSearch (re-run triage over a time range), not from
  the bus. That is acceptable, and arguably better, because the replay then uses the current
  fingerprints.
- If a deployment ever needs very high post-triage throughput or long bus retention, RabbitMQ
  Streams (same broker) is the first step before considering Kafka.
