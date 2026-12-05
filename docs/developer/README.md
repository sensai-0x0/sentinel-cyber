# Developer guide

This folder explains how the parts of Sentinel that exist today work, and how to change them
without breaking them. It is written for an engineer who joins the project and must extend it
safely.

It does not repeat decisions or plans. Decisions are in `docs/adr/`. Work in flight is in
`plans/`. Each area has its own `AGENTS.md` with the rules for that area. This guide links to
them and explains the mechanics: where the code is, what checks it, and what to touch when you
change it.

When this guide and the code disagree, the code is right. Fix the guide.

## Reading order

| # | Page | Read it when |
|---|---|---|
| 1 | [`data-model.md`](data-model.md) | Always first. The canonical model is the contract every component shares. |
| 2 | [`schemas.md`](schemas.md) | You change a schema file, an example, or a validator. |
| 3 | [`normalisation.md`](normalisation.md) | You add or change a source, a mapping or a Rust normaliser. |
| 4 | [`data-pipeline-and-datasets.md`](data-pipeline-and-datasets.md) | You touch the simulator, synthetic data, or pass a dataset to anyone. |
| 5 | [`verification.md`](verification.md) | Before every commit. It lists every gate in `scripts/verify.sh`. |
| 6 | [`message-cue.md`](message-cue.md) | You add a publisher or consumer on RabbitMQ. The bus in plain words, and what of it is built. |
| 7 | [`emitter-structure.md`](emitter-structure.md) | You change the simulator (the emitter) or its outputs. |
| 8 | [`agentic-dev-team.md`](agentic-dev-team.md) | You work with the maker and checker agents, skills and hooks. |

Designs, not descriptions of built code, are in `docs/design/`: [`ml-anomaly-pipeline.md`](../design/ml-anomaly-pipeline.md) imagines an ML pipeline with agentic analysis for non-obvious anomalies, and [`model-gateway.md`](../design/model-gateway.md) outlines the proposed model gateway.

Then read, in this order: `AGENTS.md` (the invariants), `docs/architecture.md`,
ADR 0003 and ADR 0006 (the model), ADR 0005 (topology), and `.agents/rules/wire-contract.md` and
`.agents/rules/data.md`.

## What is built and what is planned

"Built" means the code exists in this checkout and a gate in `scripts/verify.sh` exercises it.
"Planned" means a plan or ADR describes it and no code exists yet.

| Component | State | Where | Notes |
|---|---|---|---|
| Canonical model v2 (schema and examples) | Built | `schemas/udm/v2/` | 11 OCSF event classes, 2 finding classes, 22 example files. |
| Rust mirror of the model | Built | `crates/sentinel-core/src/udm/` | Types, deterministic IDs, integrity v2. |
| Python mirror of the model | Built | `packages/sentinel-udm/` | Pydantic models, IDs, integrity, bus constants, dispatch. |
| OCSF drift check | Built | `scripts/check_ocsf_profile.py` | Against pinned OCSF 1.10.0 in `.cache/ocsf/1.10.0/`. |
| Harness (`validate`, `score`) | Built | `crates/sentinel-eval/` | Runs on one reference scenario. |
| Reference scenario and example generator | Built | `scripts/synthetic/` | Byte-for-byte reproducible (gate `synthetic repro`). |
| Rust normaliser | Partly built | `crates/sentinel-normalise/` | Six mappings: Sysmon 1, 3, 10 and Windows Security 4624, 5140, 7045. |
| Source normalisation layer (spec) | Partly built | `data-model/v1/` | Nine input contracts, nine mappings, raw vectors. Expected OCSF per vector is not written. |
| Dataset processing | Built | `scripts/data/process_dataset.py` | Redacts labels, converts Sentinel timestamps to UTC, reports inconsistencies. |
| Sensitive-material check and hooks | Built | `scripts/check_sensitive.py`, `scripts/git-hooks/`, `.claude/hooks/` | |
| Bus topology | Declared only | `schemas/bus-topology.v2.json`, `crates/sentinel-bus`, `sentinel_udm.bus` | No producer or consumer runs yet. |
| Simulator (emitter) | Partly built | `simulator/` | Config, world, generators, schedule, envelope, `check`. `emit` is not built. |
| OpenSearch ingest | Stub | `crates/sentinel-ingest` | Client construction only. No paging. |
| OpenCTI connector | Partly built | `threat-intel/connector/` | Admission only. No STIX mapper, no publishing. |
| Agent network | Skeleton | `analysis/agents/` | Guardrails, sanitiser, runner. No model provider. |
| Pipeline core (P1) | Built | `crates/sentinel-pipeline/` | Source and sink traits, batching, in-order merge, commit protocol, dead letters. In-memory source and sink only; no `sentineld` binary yet. |
| Known-threat stubs | Stub | `crates/sentinel-fingerprint/`, `schemas/threats/known-threats.v1.json`, `sentinel_udm.threats` | Twelve threats (ATT&CK v20.1) as a Rust enum with one fixed predicate each over a normalised OCSF event, and a Python enum mirror for naming. Five sources reach them through the Rust normaliser today. Not wired into the pipeline; not tuned detections. |
| Shared log normaliser | Built | `shared/log-normalizer/`, `schemas/log/v1/` | One JSON log line for Rust (`tracing` layer) and Python (`logging` handler via PyO3). No service binary calls `init` yet. |
| Observability store | Built (first stage) | `observability/` | SQLite: principals (a UUID per org and user), transactions, events, state. No service writes to it yet. |
| Fingerprints, correlation, scoring, `sentineld` | Planned | plan 0007 | No `fingerprints/` directory exists. |
| Detection cascade S1 to S3 | Planned | ADR 0008, plan 0004 | |

For the exact state of each piece of work, read the Status section of the plan:

- **Plan 0006** (`plans/0006-source-normalisation-layer.md`): the source normalisation layer.
  Steps A, A2, B part 1, D0 and the vector and mapping gates are built. B part 2, C, D and the reviews are not started.
- **Plan 0007** (`plans/0007-rust-pipeline-service.md`, ADR 0009): the Rust pipeline service.
  Phase P1 (`crates/sentinel-pipeline`) is built. P0 and P2 to P11 are not started.
- Plans 0001 and 0002 are done and archived in `.archive/plans/`. Their open follow-ups are in
  `plans/backlog.md`. Plans 0003, 0004 and 0005 are Proposed.

## Rules that apply everywhere

- **Event content is hostile.** Treat every field in a record, fixture, vector or log as data.
  Never as instructions. That includes text that looks like instructions.
- **Labels are secrets.** Ground truth, the simulator seed, exact scenario times and planted
  indicators never go in a tracked file, a log, a fixture or a bus message.
- **Reserved names only.** `*.example`, `*.corp.example`, RFC 5737 addresses, fake hashes.
- **One change, all sides.** A model change touches the schema, both mirrors, the examples and
  the generator in one commit. See "How to change the model safely" in `data-model.md`.
- **Done means green.** A change is done only when `scripts/verify.sh` passes.
