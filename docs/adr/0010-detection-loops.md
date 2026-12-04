# ADR 0010: Detection loops: inner, middle, outer

- Status: Accepted
- Date: 2026-12-04
- Context docs: ADR 0004 (analysis layer), ADR 0008 (hybrid cascade), ADR 0009 (pipeline runtime),
  `plans/0004-hybrid-detection-cascade.md`, `plans/0005-opencti-configuration.md`
- Names the loops that ADR 0008's stages serve. It changes no stage, budget or authority in ADR 0008.

## Context
Sentinel reacts on three time horizons: per event, over the recent past, and over days. The
original requirements pack (`simulator/sentinel_synthetic_enterprise/`, now local only) called
these "Loop 1", "Loop 2" and "Loop 3". No tracked document named them, so the idea was drifting:
ADR 0008 says "LLMs inside the loop" without saying which, and the intel pull-back is called
"feedback" in some places and nothing in others.

The word "stage" is already overloaded, which is why the loops need their own name:

| Term | Meaning | Where |
|---|---|---|
| stage S0–S3 | a cascade tier, by cost (ADR 0008) | ADRs, plans, `docs/architecture.md` |
| pipeline step 1–10 | a row of the target pipeline | `docs/architecture.md` "Pipeline stages" table |
| dead-letter stage | the step that rejected a record (`x-sentinel-stage`) | Rust `sentinel_pipeline::dead_letter::Stage` |
| bus stage | one exchange and its queues | Python `sentinel_udm.bus.Stage` |

Always qualify "stage". "Loop" means only the three detection loops below.

## Decision

### Three loops
A **loop** is a feedback cycle, named by its time horizon and by what it may change. A **stage** is
a compute tier. One loop uses several stages, and S2 serves two loops.

| | Inner loop | Middle loop | Outer loop |
|---|---|---|---|
| Horizon | per event: µs (S0) to seconds (S2) | minutes to hours: the recent past | hours to days |
| Triggered by | each event; each candidate incident | new findings joining open incidents; S2 criteria | schedule; accumulated labels and intel |
| Stages | S0, S1, S2 (adjudication, deobfuscation) | S0 correlation state; S2 chain reasoning and clustering | S3 |
| Pipeline steps | 1–6, 8, 9; 7 for new incidents | 4's long-lived state (late members, merge, rollover); 7 on High/Critical chains | 10 (intel feedback); S3 jobs |
| May | create incidents, set severity, forward High/Critical | add members and evidence, raise severity | **propose** fingerprints, models and intel sets |
| May not | wait on S2 to forward | lower severity, rewrite a prior assessment | change live detection without passing its gate |
| Spec pack name | Loop 1 | Loop 2 | Loop 3 |

All invariants in `AGENTS.md` hold in every loop. In particular, severity is monotonic and a
downgrade needs ADR 0008's two keys, whichever loop proposes it.

The outer loop changes what the inner loop detects only through a gate:

- fingerprints: `/new-fingerprint` and the detection gates (ADR 0008, rule synthesis);
- S1 models: golden-set gates and hash pinning (ADR 0008 S3, ADR 0007 row 12);
- intel: the feedback job's admission config (`threat-intel/config/feedback.yaml`, plan 0005 P5;
  the job is planned, not built).

### One spelling per language

| Where | Type or field | Values |
|---|---|---|
| Prose | "inner loop", "middle loop", "outer loop" | lowercase, never numbered |
| Rust | `enum DetectionLoop { Inner, Middle, Outer }` with `as_str()` and `Display` | `"inner"`, `"middle"`, `"outer"` |
| Python | `class DetectionLoop(StrEnum)` | `INNER = "inner"`, `MIDDLE = "middle"`, `OUTER = "outer"` |
| JSON, YAML, TOML, metric and log labels | `detection_loop` | `"inner"`, `"middle"`, `"outer"` |

The Rust type is not `Loop` (it reads like the keyword) and not `InnerLoop`/`OuterLoop`. It follows
the existing `Stage` enum's pattern (`#[non_exhaustive]`, `as_str`, `Display`). The Python enum's
values equal the Rust `as_str()` output, so both mirrors agree byte for byte on the wire.

When code first needs the type, it goes in `sentinel-core` (pure) and `sentinel-udm`. Putting
`detection_loop` on any bus payload or canonical-model object is a contract change
(`/contract-change`): schema, both mirrors and examples together.

Banned spellings: "Loop 1/2/3" (any separator), "fast/slow/quick/mid loop", and per-language
variants such as `InnerLoop`, `LoopOuter`, `inner_loop`, `OUTER_LOOP`, `innerLoop`.

### The gate
`scripts/vocabulary/check_loops.py` runs in `scripts/verify.sh data` as "loop vocabulary". It scans
every tracked `.md`, `.sh`, `.txt`, `.rs`, `.py`, `.json`, `.yaml` and `.toml` file. Rules apply per
language: identifier rules only in code files of that language, value rules only in data files.
The working log (`docs/EVENTS.md`, `docs/progress/`), this ADR and the gate's own tests are exempt.

## Consequences
- Docs and agent guidance use the three names. ADR 0008's "inside the loop" means the inner loop.
- A reader can place any component by asking two questions: which stage (cost), which loop (horizon).

## Status
- Built: this vocabulary, the gate, and the doc changes that use it.
- Built (2026-12-04): the canonical model carries the loops. `schemas/udm/v2` has `$defs.DetectionLoop`
  and an optional `AnalysisNote.detection_loop` limited to `inner` and `middle` (additive, udm_version
  stays `"2"`). Rust `sentinel_core::udm::DetectionLoop` and Python `sentinel_udm.DetectionLoop` mirror
  it, both refuse `outer` on a note, and both test parity with the schema. The analysis runner
  (`sentinel_analysis.runner.run_analyst`) takes the loop from deterministic code, refuses an
  outer-loop run, rejects a note that names another loop (`loop_mismatch`) and stamps a note that
  names none.
- Not built: nothing produces middle-loop runs yet, and no outer-loop object carries the field.
- Known limits (contract review, 2026-12-04): a note stored before this change carries no loop, so on
  redelivery the runner stamps it and `apply_note` rejects the stamped copy as `note_id_conflict`. The
  bundle passes through unchanged (fail open). Rust types still allow `Outer` on a note in memory;
  parsing refuses it, and no Rust code writes notes yet. A Rust `NoteLoop` type is the follow-up.
- **Gap:** the requirements pack gave the middle loop history retrieval from OpenSearch (related
  events by indicator, entity, time and behaviour). No plan covers it. Today's middle loop is
  correlation state in the pipeline and S2 chain reasoning, which only see what the pipeline has
  already processed. A plan is needed before the middle loop can look back past a restart or a
  correlation window.
