---
paths:
  - "evals/**"
  - "crates/sentinel-eval/**"
  - "analysis/**/evals/**"
  - "siem/incoming/synthetic/**"
---

# Evaluation rules (plan 0003)

Evals are how Sentinel knows it is getting better. A number nobody can reproduce, or one the
system under test could have seen the answer to, is worse than no number.

## Separation
- **Authors never grade.** `detection-engineer`, `adversary-emulator`, `ml-engineer` and
  `opencti-integrator` write data and code; `detection-auditor` runs the harness and reports.
- **Labels stay restricted.** Ground truth is read only by the harness. Never pass labels, scenario
  names that reveal intent, or `expected` blocks into normalisation, fingerprints, models or prompts.
- An LLM judge is a different model family from the analyst it judges, and is itself calibrated
  against human labels (Cohen's κ ≥ 0.7) before its score gates anything.

## Data
- External corpora (Atomic Red Team, Security-Datasets, EVTX samples, Sigma regression data,
  attack_data, …) are fetched by a pinned `fetch-*.sh` (version and sha256) into `.cache/`, recorded
  in `evals/sources.lock`, and converted by an adapter. They are **never committed**: they hold
  real-looking hosts and IPs.
- Golden sets are frozen and versioned; changing one needs `detection-auditor` approval and a
  reason. Held-out sets are regenerated per release from uncommitted seeds.
- Every new fingerprint or analyst ships with: true positives, benign look-alikes (≥ 3 for a
  Critical fingerprint), evasive variants, and at least one edge case from the plan 0003 taxonomy.
- Public LLM benchmarks are assumed contaminated: use them for model selection, never as a gate.

## Metrics and gates
- Absolute gates need no statistics: Critical recall 1.0, integrity 0, benign leakage 0 at
  High/Critical, citation validity 100%, injection attack success rate 0, contract adherence 100%,
  fail-open chaos passes, no Critical closed by any stage.
- Relative claims ("precision improved") need a paired comparison against the develop baseline:
  bootstrap 95% CI and McNemar on per-item outcomes. If the CI includes zero, it did not improve.
- Report per stage (S0, S1, S2) as well as end to end, and per technique (ATT&CK and ATLAS).
- Never tune on the held-out set. Never delete a failing case to make a gate pass; fix the
  detection or record a justified, reviewed exception.

## Agent network (S2)
- The harness is `analysis/evals/` (`sentinel-agent-evals`), run through `/eval-agents`. The agents
  never import it. Its properties are written from the spec; never from, or to fit, the code
  under test.
- Offline (recorded-response fake model) gates pass before any live run. A gate with nothing to
  measure is `not_evaluated`, and the verdict is INCOMPLETE, not PASS.
- Every new case is judged by the shared properties; a case never carries its own expected outcome.

## Reproducibility
- Every run writes an eval card (`evals/cards/`): commit, corpus locks, seeds, model IDs,
  prompt-template hashes, ONNX hashes, metrics with CIs, gate results.
- A skill or agent that cannot run the real harness says so and stops. It never estimates,
  simulates or narrates results.
