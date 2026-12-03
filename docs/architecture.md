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

All three speak the canonical model in `schemas/udm/v2/` (ADR 0003, ADR 0006): OCSF 1.10.0 for
events and findings, STIX 2.1 for intel, CloudEvents 1.0 on the bus, ATT&CK v20.1, W3C Trace
Context. Services are separate, each on its own network, and RabbitMQ is the only shared hop (ADR 0005).

## Pipeline stages

| # | Stage | Zone | Lang | In → out | Key properties |
|---|---|---|---|---|---|
| 1 | **Ingest** | data | Rust | OpenSearch or `sentinel.raw` → `RawRecord` | One `Source` trait: PIT + `search_after` (production) or AMQP (emitter, harness); checkpointed, bounded concurrency |
| 2 | **Normalise** | data | Rust | `RawRecord` → OCSF events + `Entity` | One `Normaliser` per source (`crates/sentinel-normalise`); every source field kept (`unmapped`, `raw_data`); unknown shapes dead-lettered with a reason |
| 3 | **Fingerprint** | analysis | Rust | OCSF events → OCSF Detection Finding (2004) | Four layers; deterministic; atomic hits carry the OCSF osint profile → STIX indicator |
| 4 | **Correlate + close** | analysis | Rust | findings → `IncidentBundle` (OCSF Incident Finding 2005) | Groups by shared entities and time; closed under reference: nothing left behind |
| 5 | **Score** | analysis | Rust | `IncidentBundle` | Pure, monotonic, explainable (`triage_reasons`) |
| 6 | **Bus** | — | — | `IncidentMessage` on `sentinel.incidents` | CloudEvents, quorum queues, DLX, at-least-once (ADR 0002, topology v2) |
| 7 | **Agentic analysis** | analysis | Python | bundle → bundle + `AnalysisNote` → `sentinel.analysed` | Only when criteria say it adds value; claims verified, raise-only, fail open (ADR 0004) |
| 8 | **Admit** | intel | Python | `WireIncidentBundle` | High/critical only, integrity, origin policy, size limit |
| 9 | **Publish** | intel | Python | bundle → STIX 2.1 → OpenCTI | Idempotent IDs, every member represented, TLP marking |
| 10 | **Feedback** | intel | Python | OpenCTI → STIX `Indicator` | Compiled into the atomic fingerprint layer |

## Fingerprint layers

1. **Atomic**: IOC equality (hash, IP, domain, JA3/JA4). Hash-set lookup. Sourced from OpenCTI.
2. **Behavioural**: single-event predicates (Sigma-like) → ATT&CK technique + base confidence.
3. **Sequence**: ordered technique chains per entity within a window. Kill-chain progression
   is the strongest severity amplifier, because individual steps are often benign alone.
4. **Statistical**: rarity and anomaly. Raises confidence, never sole basis for Critical.

## Planned: the hybrid cascade and the AI threat model

The layers above are stage **S0** of the detection cascade decided in ADR 0008: S0 deterministic
Rust on every event, S1 calibrated ML embedded in Rust (ONNX), S2 LLM analysts on the uncertain band
only, S3 offline distillation and rule proposals. Lowering severity needs two independent keys, and
never the LLM alone. ADR 0007 threat-models every AI component on MITRE ATLAS 2026.11. Neither is built
yet; plans 0003 (evaluation) and 0004 (cascade) are the work.

## Why this split

- Throughput and predictable latency on the hot path → Rust, the official `opensearch` crate,
  bounded channels.
- OpenCTI's SDK (`pycti`) is Python-first and tracks the platform release-for-release. Rewriting
  it would be a liability.
- A single, versioned JSON contract between them keeps both sides independently testable.

## Measuring accuracy and completeness

`sentinel-eval` is the harness. `validate` checks that any canonical-model data conforms to the schema and is
referentially intact (integrity v2). `scripts/check_ocsf_profile.py` checks it uses only real
OCSF 1.10.0 classes, attributes and enums. `score` matches predicted incidents to the ground truth in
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
- Where LLM assistance adds value: answered by ADR 0008 (S2 adjudicates the uncertain band and explains
  chains; it never lowers severity).
