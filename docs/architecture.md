# Sentinel architecture

## Problem

A SIEM produces far more events than analysts or a threat-intel platform can absorb. Most
are noise. The few that matter need to reach OpenCTI fast, already linked to the adversary
behaviour they represent, so hunters can pivot from "an alert fired" to "this is credential
dumping on a tier-0 host, and here are the related indicators."

## Three zones

| Zone | Directory | Question it answers |
|---|---|---|
| Data | `siem/` | What happened? (raw logs → normalised events and entities) |
| Analysis | `analysis/` | Which events belong together, how bad is it, what does it mean, what next? |
| Intel | `threat-intel/` | What does this tell the wider world, and what does the world tell us back? |

All three speak the unified data model in `schemas/udm/v1/` (ADR 0003).

## Pipeline stages

| # | Stage | Zone | Lang | UDM in → out | Key properties |
|---|---|---|---|---|---|
| 1 | **Ingest** | data | Rust | OpenSearch → `LogEvent` | PIT + `search_after`, checkpointed, bounded concurrency |
| 2 | **Normalise** | data | Rust | `LogEvent` → `Event` + `Entity` | Declarative mappings (`siem/config/mappings/`); unknown shapes are dead-lettered, not a crash |
| 3 | **Fingerprint** | analysis | Rust | `Event` → `Finding` | Four layers; deterministic |
| 4 | **Correlate + close** | analysis | Rust | `Finding` → `Incident` | Groups by shared entities and time; closes under reference: nothing left behind |
| 5 | **Score** | analysis | Rust | `Incident` | Pure, monotonic, explainable (`triage_reasons`) |
| 6 | **Agentic analysis** | analysis | Python | `Incident` → `+AnalysisNote` | Only when criteria say it adds value; claims verified, raise-only (ADR 0004) |
| 7 | **Gate** | analysis | Rust | `WireIncident` | Only high/critical leave, with every member |
| 8 | **Bus** | — | — | `WireIncident` | RabbitMQ quorum queue, DLX, at-least-once (ADR 0002) |
| 9 | **Admit + publish** | intel | Python | `WireIncident` → STIX 2.1 | Integrity, origin policy, idempotent IDs, every member represented |
| 10 | **Feedback** | intel | Python | OpenCTI → `Indicator` | Compiled into the atomic fingerprint layer |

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

## Measuring accuracy and completeness

`sentinel-eval` is the harness. `validate` checks that any UDM data conforms to the schema and is
referentially intact. `score` matches predicted incidents to the ground truth in
`siem/incoming/synthetic/**/scenario.json` and reports:

- precision, recall and F1 per severity, and recall per ATT&CK technique;
- **completeness** per detected incident: the share of expected events, entities and techniques
  carried, and whether the chain order is right;
- benign leakage (look-alikes pulled into incidents) and integrity violations.

Gates: Critical recall 100%, completeness 100%, zero integrity violations, zero benign leakage,
High precision no worse than the develop baseline. Synthetic data is authored by people and by
agents (`/new-scenario`, `adversary-emulator`); every production false negative becomes a scenario.

## Open questions

- Source: raw indices vs OpenSearch Security Analytics findings vs both.
- Where LLM assistance adds value (alert summarisation for the Incident description is a safe
  start; anything that lowers severity is out of bounds).
