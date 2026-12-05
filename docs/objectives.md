# Objectives

> Living document. The destination is allowed to move; undocumented movement is not.
> Revisions are logged in [`EVENTS.md`](EVENTS.md), and the diff is in git.

## North star

Turn a high-velocity SIEM stream into complete, explainable, measured threat intelligence.
Every piece of malicious activity becomes one incident that carries everything it is made of,
and the high and critical ones reach OpenCTI as STIX 2.1 — linked to ATT&CK, fast enough to
matter, and defensible in front of a hunter.

## What success looks like

| Question | The answer we owe | Measured by |
|---|---|---|
| Did we catch it? | Recall per severity and per ATT&CK technique | `sentinel-eval score` |
| Did we carry all of it? | Completeness: events, entities, techniques, intel refs | integrity gates |
| Did we cry wolf? | Benign leakage; High precision no worse than baseline | eval diff per branch |
| Can a human trust it? | Non-empty triage reasons; every claim cites evidence | schema + review |
| Is it safe to ship? | Only high/critical leave; synthetic never reaches a production OpenCTI; re-delivery upserts | admission tests |

Plan 0003 makes these blocking: Critical recall 1.0, zero integrity violations, zero benign
leakage at High/Critical, 100% citation validity, and a prompt-injection attack success rate of 0.

## Non-goals

- Not a general-purpose SIEM or a log store. Sentinel reads a stream; it does not become one.
- Not an autonomous responder. It publishes intelligence for humans and tools to act on.
- Not an LLM with a hunch. Deterministic code is the floor; agents may raise severity, never lower
  it, and never see ground truth.
- Not a second canonical model. `schemas/` is the source of truth; everything else mirrors it.

## Now (as of 2026-12-04)

**Milestone: plans 0003–0005 — measure it, cascade it, exercise it.**

| Track | State | Evidence on `origin/develop` |
|---|---|---|
| Canonical model v2 | Landed | `schemas/udm/v2/` (15 examples); v1 removed; plan 0002 **Done**, archived in `.archive/plans/` (open follow-ups in `plans/backlog.md`) |
| Rust normaliser | Landed, first cut | `crates/sentinel-normalise` (Sysmon, Windows Security, winlog) + golden tests; seven more sources are plan 0006 step C |
| Python uv workspace | Landed | `packages/sentinel-udm`, `threat-intel/connector`, `analysis/agents` |
| Bus topology v2 | Landed | `schemas/bus-topology.v2.json`; `sentinel.raw`, `sentinel.incidents`, `sentinel.analysed` |
| Analysis over the bus (PoC) | Landed; Python half | `packages/sentinel-amqp`, `analysis/service`; bridge stands in for the Rust producer; review `docs/reviews/2026-12-04-analysis-pipeline.md` |
| Simulator emitter | Landed; benign only | `simulator/emitter/main.py`, `publishers/`, 29 tests + 1 broker integration test; gated by `scripts/verify.sh` |
| ATLAS threat model and lookup | Landed | ADR 0007; offline 2026.11 lookup pinned by sha256 |
| Evaluation programme | Proposed; E0 running | plan 0003; `sentinel-eval score` and five gates |
| Hybrid cascade S0–S3 | S0 stubs only | ADR 0008, plan 0004; `crates/sentinel-fingerprint` holds 12 `KnownThreat` stubs; no rule engine, `triage` or `score` yet |
| OpenCTI exercise | Proposed | plan 0005 |
| Rust pipeline service | P1 landed | ADR 0009, plan 0007; `crates/sentinel-pipeline` (sources, sinks, batching, commit protocol, dead letters) |
| Logging | Landed | `shared/log-normalizer` (`sentinel-log`): one Rust normaliser behind the tracing layer and the Python handler; `schemas/log/v1` |
| Observability store | Landed | `observability/` (`sentinel-obs`), store schema version 4 |
| Dataset check | Landed | `scripts/data/process_dataset.py`; plan 0006 step D0 |
| Product track | Opened; framework only | `docs/product/`: competency standard (L0–L6, D1–D8), readiness R0–R4, register with T1–T3 and I-001–I-005 at R0 |

The README's "Status (honest)" table is the public summary. This is the working view and may be a
step ahead; when they disagree, the evidence column wins and the discrepancy gets a log entry.

Baseline: `scripts/verify.sh` passes 29/29 on develop at `0c6e500` (2026-12-04, S-0007), including the simulator's
own sync, ruff, format, mypy and pytest gates (29 tests). The Clippy debt recorded in entry 0002 is
paid. The simulator emits benign telemetry only: scenario emitters and the restricted ground-truth
writer are the next piece, and `main` says so at startup rather than writing labels it cannot
support.

Plan 0002's contract is the floor everything else stands on: the normaliser consumes `RawRecord`,
the agent network consumes incident bundles, and the connector admits them for STIX. The next
milestone is not more contract; it is proof — gates, cascade, and an OpenCTI exercise.

## Milestone history

| Plan | Theme | State | Landed |
|---|---|---|---|
| 0001 | Unified data model v1 + deterministic harness | Landed | `38ad9d1` (merge) |
| 0002 | Canonical model v2, normaliser, Python workspace, bus v2 | Landed, pending review | `7a14d3e` (merge); tip `18bcc78` |
| 0003–0005 | Evaluation programme, hybrid cascade, OpenCTI exercise | Proposed | — |

## Open questions

- Which public corpora come first: Atomic Red Team for breadth, OTRF/Splunk attack data for
  fidelity, or SigmaHQ for regression? Plan 0003 lists the candidates; the first adapter sets the
  shape of the rest.
- Where does S1 training data come from before there is a production incident stream? Synthetic
  incidents and public corpora are the honest answer until the exercise stack has history.
- How do we keep the exercise OpenCTI incapable of leaking synthetic data into a production
  instance while still exercising the real connector? Plan 0005 treats this as a configuration
  problem, not a policy promise.

- Which idea from the product register gets the first probe? The register cannot answer this alone:
  buyer pain (V1) is unscored until the product owner's elicitation settles it.

## How this file evolves

- Changing the north star or a non-goal requires an ADR in `docs/adr/` and a log entry.
- Changing the "Now" table is routine: update it when a track moves, and say so in `EVENTS.md`.
- The invariants are not repeated here. They live in `AGENTS.md` and are not negotiable.
- Every status claim needs evidence. If it cannot point at a path, a command or a commit, it is
  a wish, not an objective.
