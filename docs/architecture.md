# Sentinel architecture

## Problem

A SIEM produces far more events than analysts or a threat-intel platform can absorb. Most
are noise. The few that matter need to reach OpenCTI fast, already linked to the adversary
behaviour they represent, so hunters can pivot from "an alert fired" to "this is credential
dumping on a tier-0 host, and here are the related indicators."

## Pipeline stages

| # | Stage | Lang | Responsibility | Key properties |
|---|---|---|---|---|
| 1 | **Ingest** | Rust | Pull from OpenSearch indices (raw logs and/or Security Analytics findings) using point-in-time + `search_after` | Checkpointed, resumable, bounded concurrency |
| 2 | **Normalise** | Rust | Map source-specific docs to ECS-shaped events | Unknown shapes → dead letter, not crash |
| 3 | **Triage** | Rust | Assign severity + reasons from rule severity, asset criticality, context | Pure, monotonic, explainable |
| 4 | **Fingerprint** | Rust | Match against the four-layer fingerprint library; may raise severity | Deterministic floor; stats advisory only |
| 5 | **Gate** | Rust | Forward only `high`/`critical` | The only place filtering happens |
| 6 | **Bus** | — | Durable hand-off (proposed: NATS JetStream) | At-least-once, replayable |
| 7 | **Publish** | Python | Map to STIX 2.1 and send as an OpenCTI connector | Idempotent upsert via deterministic IDs |
| 8 | **Feedback** | Python→Rust | Pull indicators and attack patterns from OpenCTI into the atomic fingerprint layer | Scheduled refresh |

## Fingerprint layers

1. **Atomic**: IOC equality (hash, IP, domain, JA3/JA4). Hash-set lookup. Sourced from OpenCTI.
2. **Behavioural**: single-event predicates (Sigma-like) → ATT&CK technique + base confidence.
3. **Sequence**: ordered technique chains per entity within a window. Kill-chain progression
   is the strongest severity amplifier, because individual steps are often benign alone.
4. **Statistical**: rarity and anomaly. Raises confidence, never sole basis for Critical.

## Why this split

- Throughput and predictable latency on the hot path → Rust, the official `opensearch` crate,
  bounded channels.
- OpenCTI's SDK (`pycti`) is Python-first and tracks the platform release-for-release. Rewriting
  it would be a liability.
- A single, versioned JSON contract between them keeps both sides independently testable.

## Measuring accuracy

A labelled corpus in `fixtures/` drives an evaluation harness that reports precision, recall
and F1 per severity class and per technique. Gates: Critical recall = 100%; High precision
non-regressing. Every production false negative becomes a fixture.

## Open questions

- Bus choice: NATS JetStream vs Redis Streams vs Kafka (see ADR 0001; leaning JetStream for
  operational simplicity at this scale).
- Source: raw indices vs OpenSearch Security Analytics findings vs both.
- Where LLM assistance adds value (alert summarisation for the Incident description is a safe
  start; anything that lowers severity is out of bounds).
