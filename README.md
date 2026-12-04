# Sentinel

<p align="center">
  <img src="docs/assets/dabbling-clock.svg" alt="A clock that started at 1:00:00 and is still counting up" width="420">
</p>

> **Build time: about one hour.** The clock above starts at 1:00:00 and counts up from there.
> It is the most accurate project estimate in this repository.

**From SIEM noise to measured threat intelligence.**

Most organisations have three things that rarely meet: a SIEM full of alerts nobody can read in
time, a threat-intelligence platform that knows what adversaries do, and an analyst team stuck in
the gap, translating one into the other by hand. Sentinel is built for that gap.

```
   SIEM (OpenSearch)                    alert accuracy                       threat intelligence (OpenCTI)
   every event, at line rate  ──►  fingerprints + context + ML + LLM  ──►  High/Critical incidents as STIX 2.1
          ▲                         measured against ground truth                       │
          └──────────────────── indicators and attack patterns flow back ◄──────────────┘
```

## Goals
Each goal comes with the hypothesis we are testing and how we will know.

1. **Bolt on, and bridge the SIEM (OpenSearch) and threat intelligence (OpenCTI).**
   *Hypothesis:* if Sentinel only reads from OpenSearch and only writes STIX 2.1 to OpenCTI, with a
   durable RabbitMQ bus between its stages, it can join an existing SOC without changing either
   platform. *Measured by:* nothing in either platform changes beyond a read-only user and a
   connector ([ADR 0005](docs/adr/0005-runtime-topology.md)).
2. **A harness that maximises determinism and keeps higher-latency LLM calls to a minimum.**
   *Hypothesis:* deterministic stages (Rust fingerprints, then embedded ML) can settle most incidents
   on their own, so an LLM is needed only for the uncertain band, and code checks its output.
   *Measured by:* the same input gives the same verdict, and LLM calls per incident and their
   latency stay within budget ([ADR 0008](docs/adr/0008-hybrid-detection-cascade.md),
   [plan 0003](plans/0003-evaluation-programme.md)).
3. **Anomaly detection with few false positives, high alert accuracy and reasonable latency.**
   *Hypothesis:* assembling related events into one incident and scoring it with context (asset,
   identity, intel, baseline) before setting severity cuts false positives compared with
   single-alert rules, without losing Criticals. *Measured by:* precision and Critical recall
   against restricted ground truth, and p95 end-to-end latency
   ([plan 0004](plans/0004-hybrid-detection-cascade.md)).

**Stretch goal:** automated fingerprints, modelled from heuristics and a knowledge graph of the
actions an adversary takes. A key focal point for Orion Defensive AI.
*Hypothesis:* if adversary behaviour is a graph of entities linked by ATT&CK-mapped actions, then
recurring paths in confirmed incidents and OpenCTI intel can be mined and proposed as new
fingerprints. *Measured by:* the share of proposed fingerprints that pass the eval harness
(true positive, true negative and evasion cases) before anyone promotes them.

**Stack:**
- **SIEM:** OpenSearch
- **CTI:** OpenCTI with `pycti` pinned to the platform version; STIX 2.1
- **Other:** RabbitMQ (CloudEvents 1.0 over AMQP), Rust (toolchain pinned to 1.100.1), Python 3.13
  with uv, ONNX for embedded ML, Docker; OCSF 1.10.0, MITRE ATT&CK v20.1 and MITRE ATLAS 2026.11

## Why the join matters
Each side is weaker alone.

- **A SIEM without intel** sees events but not adversaries. It fires on what a rule says, not on
  what a known campaign does next.
- **Intel without the SIEM** knows adversaries but not your estate. It cannot say "this is
  happening here, now, on these hosts, as these users."
- **Either without accuracy** drowns people. A thousand Medium alerts a day teach analysts to
  ignore alerts, and push incomplete, low-confidence sightings into the intel platform.

Joined, and measured, they compound:

- The SIEM's events become **complete incidents**: every event, entity, finding, indicator and
  ATT&CK/ATLAS step that made up one piece of malicious activity, carried together and closed
  under reference. Nothing is left behind.
- Only **High and Critical** incidents reach OpenCTI, so what arrives there is worth an analyst's
  time and links cleanly to attack patterns, sightings of known indicators, and analysis notes.
- OpenCTI's indicators and attack patterns flow **back** into Sentinel's fingerprints, so tomorrow's
  detections know what today's intel learned.
- Every number is **measured**: precision, recall, completeness, calibration, and the behaviour of
  every AI component, against labelled data the system under test never sees.

## How Sentinel keeps alerts accurate
False positives come from different places, so Sentinel uses a cascade of different tools
(ADR 0008). Each stage is cheaper and faster than the next. It decides what it can with confidence
and passes the uncertain residue up.

| Stage | What | Where | Speed | Loop |
|---|---|---|---|---|
| **S0** | Decode and normalise to OCSF; IOC matching; Sigma-style predicates; per-entity sequences; risk accumulation; asset and identity context; rarity sketches; dedup and clustering | Rust, every event | microseconds | inner |
| **S1** | Calibrated gradient-boosted ranking, anomaly detection, command-line and domain classifiers, conformal "uncertain band" | ONNX models embedded in Rust | sub-millisecond | inner |
| **S2** | LLM analysts adjudicate the uncertain band per cluster, deobfuscate, explain chains, propose hunts | Python agent network, async | seconds, on ≤ 5% of incidents | inner, middle |
| **S3** | Distil S2 decisions into S1, propose new rules, active learning | Offline | hours | outer |

The loops (ADR 0010) are the time horizons the stages serve: the **inner loop** per event, the
**middle loop** over the recent past, the **outer loop** over days, and it only proposes changes
through gates.

Rust's speed is the point: because the cheap stages see **every** event, the expensive ones see
very few. Two rules hold throughout:

- **Never silently drop a Critical.** On failure, forward at rule severity and say why.
- **Raise with one reason, lower with two.** A model can raise severity. Lowering it needs two
  independent keys, the LLM is never one of them, and Critical floors are never auto-downgraded.

## AI that is useful and hard to turn against us
Sentinel's models read attacker-controlled text all day, so its AI components are threat-modelled
on **MITRE ATLAS 2026.11** (ADR 0007). Event content enters prompts only as delimited data. Analysts
have no tools, cite evidence that must resolve inside the incident, and can only raise severity.
Budgets and fail-open behaviour keep a flood aimed at the LLM tier from delaying anything. Prompt
injection found in an event is reported as a finding (it is attacker behaviour, as in ATLAS case
study AML.CS0043). ATLAS also drives detections of adversaries who use AI themselves, such as
malware that asks an LLM for its commands (AML.CS0044).

## How we judge it
`plans/0003-evaluation-programme.md` defines the evaluation programme:

- **Corpora:** public attack corpora (Atomic Red Team, OTRF Security-Datasets, Splunk
  attack_data, SigmaHQ regression data, CTID emulation plans), plus our own synthetic organisation
  with benign look-alikes and adversarial variants.
- **Agent security suites:** CyberSecEval, AgentDojo, InjecAgent, BIPIA, garak, PyRIT.
- **Edge cases:** an explicit taxonomy, from clock skew and oversized fields to chaff floods and
  forged citations.
- **Gates that block a merge:** Critical recall 1.0, zero integrity violations, zero benign leakage
  at High/Critical, 100% citation validity, prompt-injection attack success rate 0.
- **Statistics:** bootstrap confidence intervals and paired tests against develop, so "better"
  means better.

## How we prove it to others
The same discipline applies to the product case. [`docs/product/`](docs/product/README.md) holds:

- **A competency standard.** Every external claim carries an evidence level, from L0 (asserted) to
  L6 (fielded), and is never worded above it. Eight domains say what a serious evaluator will try to
  break, from detection quality and AI security to integration and build assurance.
- **An evaluation framework.** Ideas and prototypes move through readiness levels R0–R4. Each level
  has a pass bar written before the test, kill criteria, and a checker who did not build the thing.
- **An idea register.** The three theses the product rests on, each with the result that would
  disprove it, and the ideas in flight.

Honestly, today: most domains are designed or built (L1–L2), and none are measured on public data
yet. Build assurance (gates, independent review, a traceable decision record) is already strong
evidence.

## Architecture
```
simulator ──CloudEvents/AMQP──► RabbitMQ ──► Rust: normalise → fingerprint → correlate → score
                                   ▲  ▲          │ incident bundles (sentinel.incidents)
                                   │  │          ▼
                                   │  └── Python agent network (AnalysisNotes, raise-only)
                                   └───── sentinel.analysed ──► Python OpenCTI connector ──► OpenCTI
```

- Each service runs on its own Docker network. RabbitMQ is the only shared hop, with durable
  queues, dead-lettering and idempotent consumers (ADR 0005).
- One canonical model built on standards (ADR 0006): **OCSF 1.10.0** events and findings,
  **STIX 2.1** intel, **CloudEvents 1.0** envelopes, **ATT&CK v20.1** and **ATLAS 2026.11**
  techniques, **W3C Trace Context**, and deterministic IDs everywhere.
- Ground truth is restricted: only the simulator writes it and only the harness reads it.

| Area | What |
|---|---|
| `crates/` | Rust: normalisation, the pipeline service, the bus contract, fingerprint stubs, the eval harness; (planned) the rule engine, triage and scoring |
| `fingerprints/` | ATT&CK-mapped fingerprint rules (JSON), their version lock and coverage |
| `analysis/` | Python agent network (guardrails, prompt builder, runner) and (planned) ML training |
| `threat-intel/` | Python OpenCTI connector and intel feedback |
| `packages/sentinel-udm/` | Python mirror of the canonical model |
| `schemas/` | The canonical model (JSON Schema 2020-12), bus topology, examples |
| `siem/` | Source registry, synthetic scenarios, adversarial cases |
| `simulator/` | The synthetic organisation that emits telemetry and planted attacks |
| `shared/` | Code both languages use: the log normaliser (`sentinel-log`) |
| `observability/` | SQLite store of state, transactions and events (`sentinel-obs`) |
| `docs/`, `plans/` | Decisions (ADRs 0001–0013) and work in flight (plans 0001–0007) |
| `docs/design/` | Thought pieces ahead of an ADR (an ML pipeline with agentic anomaly analysis) |
| `docs/product/` | The product track: competency standard, evaluation framework, idea register |
| `.agents/`, `.claude/` | Rules, agents and skills for the AI-assisted development team |

## Status (honest)
| Built and tested | In progress | Planned |
|---|---|---|
| Canonical model v2 with examples, detection loops and observable types, mirrored in Rust and Python with integrity checks; OCSF drift check; Rust normaliser, first cut (Sysmon, Windows Security, winlog); pipeline service P1 (sources, sinks, batching, commit protocol, dead letters); fingerprint library P0 (eight rules, version lock, coverage; rule format ADR 0013 Accepted); eval harness (`sentinel-eval validate`, `score`, five gates); Python workspace (model mirror, connector admission, agent guardrails, analysis runner); simulator emitter (benign telemetry only); shared log normaliser; observability store; offline ATT&CK and ATLAS lookups; every gate in CI | Normalisers for seven more sources (plan 0006 step C: C1, C2, C2b built); product track (framework in place, ideas at R0) | S0 rule engine (plan 0007 P2–P3: the rules exist, nothing evaluates them yet); OpenSearch read loop; triage and scoring; S1 ML and S2 LLM analysts; simulator attack scenarios and the restricted ground-truth writer; OpenCTI exercise stack (plan 0005); external corpora adapters; the ML anomaly pipeline (design guide only) |

## Developing with agents
The repository includes its own AI development team: makers and independent, read-only checkers,
plus skills such as `/ship`, `/verify`, `/new-fingerprint`, `/eval-detections`, `/eval-agents` and
`/atlas-lookup`. Start with [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md). Changes reach
`main` only through a pull request a human merges.

The hour-by-hour record of how this is being built — intent, evidence, dead ends — is in
[`docs/EVENTS.md`](docs/EVENTS.md).

## On the importance of a Chief Dabbling Officer

Every serious security team has a CISO, a SOC lead and a stack of runbooks. The best ones also
have a **Chief Dabbling Officer (CDO)**. This is the person who says "how hard can it be?" on
a Tuesday afternoon and then builds a SIEM triage pipeline before the coffee gets cold.

What the CDO does:

- **Dabbles strategically.** Rust in the morning, STIX in the afternoon, an ADR before lunch.
  None of it was on the roadmap. All of it is now on the roadmap.
- **Takes on problems nobody owns.** Rejects the idea that it needs a quarter and asks for one
  hour instead.
- **Turns "wouldn't it be cool if…" into a pull request.** Usually before the meeting about
  whether we should is over.
- **Estimates in units of "about an hour".** See the clock above. It keeps going. So does the CDO.

What the CDO does not do:

- Merge to `main`. Even dabbling has rules, and `guard-main.sh` sees everything.
- Mark a Critical as benign because an event field said so. The CDO dabbles but is not daft.
- Stop at one hour.

> **Hiring note:** if your org chart has no Chief Dabbling Officer, the role still exists.
> Someone on your team is already doing it at 11pm. Give them the title.

Licence: see [`LICENSE`](LICENSE).
