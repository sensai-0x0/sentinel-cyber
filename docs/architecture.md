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
The bus in plain words, and what of it is built: [`message-cue.md`](developer/message-cue.md).

## Pipeline stages

The table is the target design. The **State** column says what exists today; plan 0007 builds the
Rust stages and its Status section is the source of truth.

| # | Stage | Zone | Lang | In → out | Key properties | State |
|---|---|---|---|---|---|---|
| 1 | **Ingest** | data | Rust | OpenSearch or `sentinel.raw` → `RawRecord` | One `Source` trait: PIT + `search_after` (production) or AMQP (emitter, harness); checkpointed, bounded concurrency | Partly built: the `Source` trait and an in-memory source (`crates/sentinel-pipeline`); OpenSearch client construction only (`crates/sentinel-ingest`); no AMQP source |
| 2 | **Normalise** | data | Rust | `RawRecord` → OCSF events + `Entity` | One `Normaliser` per source (`crates/sentinel-normalise`); every source field kept (`unmapped`, `raw_data`); unknown shapes dead-lettered with a reason | Partly built: six Windows mappings; seven more sources specified in `data-model/v1` |
| 3 | **Fingerprint** | analysis | Rust | OCSF events → OCSF Detection Finding (2004) | Four layers; deterministic; atomic hits carry the OCSF osint profile → STIX indicator | Planned |
| 4 | **Correlate + close** | analysis | Rust | findings → `IncidentBundle` (OCSF Incident Finding 2005) | Groups by shared entities and time; closed under reference: nothing left behind | Planned |
| 5 | **Score** | analysis | Rust | `IncidentBundle` | Pure, monotonic, explainable (`triage_reasons`) | Planned |
| 6 | **Bus** | — | — | `IncidentMessage` on `sentinel.incidents` | CloudEvents, quorum queues, DLX, at-least-once (ADR 0002, topology v2) | Python edge built (`packages/sentinel-amqp`): confirmed publish, at-least-once consume, DLX; `sentinel-bridge` stands in for the Rust producer; the agent network consumes and publishes. No Rust producer yet |
| 7 | **Agentic analysis** | analysis | Python | bundle → bundle + `AnalysisNote` → `sentinel.analysed` | Only when criteria say it adds value; claims verified, raise-only, fail open (ADR 0004) | Proof of concept: gate, four analysts (Claude, or a deterministic fake), orchestrator, budgets, telemetry, bus service; network evals (`analysis/service`) |
| 8 | **Admit** | intel | Python | `WireIncidentBundle` | High/critical only, integrity, origin policy, size limit | Built: admission |
| 9 | **Publish** | intel | Python | bundle → STIX 2.1 → OpenCTI | Idempotent IDs, every member represented, TLP marking | Planned |
| 10 | **Feedback** | intel | Python | OpenCTI → STIX `Indicator` | Compiled into the atomic fingerprint layer | Planned |

## Fingerprint layers

1. **Atomic**: IOC equality (hash, IP, domain, JA3/JA4). Hash-set lookup. Sourced from OpenCTI.
2. **Behavioural**: single-event predicates (Sigma-like) → ATT&CK technique + base confidence.
3. **Sequence**: ordered technique chains per entity within a window. Kill-chain progression
   is the strongest severity amplifier, because individual steps are often benign alone.
4. **Statistical**: rarity and anomaly. Raises confidence, never sole basis for Critical.

## Planned: the hybrid cascade and the AI threat model

The layers above are stage **S0** of the detection cascade decided in ADR 0008: S0 deterministic
Rust on every event, S1 calibrated ML embedded in Rust (ONNX), S2 LLM analysts on the uncertain band
only, S3 offline distillation and rule proposals. ADR 0010 names the loops they serve: the inner
loop (per event: S0, S1, S2 on new incidents), the middle loop (correlation state and S2 chain
reasoning over the recent past) and the outer loop (S3 and step 10, intel feedback), which only
proposes changes through gates. Lowering severity needs two independent keys, and
never the LLM alone. ADR 0007 threat-models every AI component on MITRE ATLAS 2026.11. Neither is built
yet; plans 0003 (evaluation) and 0004 (cascade) are the work.
Every S2 call would go through one model gateway, outlined (proposed, not built) in [`model-gateway.md`](design/model-gateway.md).

## Local stack and monitoring

`deploy/docker-compose.yml` runs the ADR 0005 topology on one machine. It brings up RabbitMQ (topology
and per-service users generated from `schemas/bus-topology.v2.json`), OpenSearch, the simulator,
and the LLM egress proxy. That proxy is the analysis network's only way out, and
`deploy/checks/llm-egress.sh` proves it. OpenCTI is an opt-in profile. The monitoring of ADR 0016
(Proposed) runs beside them: OpenTelemetry Collector, Prometheus, Alertmanager, Loki with Alloy,
Tempo, Grafana and cAdvisor. `sentineld`, the agent network and the connector are not in the
stack yet, because they have no entry points. `deploy/README.md` has the details.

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
