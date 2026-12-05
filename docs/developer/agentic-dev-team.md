# Agents and skills

Defined in `.claude/agents/` and `.claude/skills/` (project scope, shared via git).

Design principles:
- **Maker ≠ checker.** The agent that writes a fingerprint never grades it. The agent that
  changes the contract never approves it.
- **Least privilege.** Reviewers and auditors are read-only plus test commands. Only makers
  get `Edit`/`Write`, and only for their own area.
- **Evidence over assertion.** Every detection agent's output ends in numbers from the eval
  harness, not "looks good".

## Agents (`.claude/agents/*.md`)

| Agent | Role | Tools | Writes to |
|---|---|---|---|
| `architect` | Designs cross-boundary changes, writes plans and ADRs, splits work into tasks for the others | Read, Grep, Glob, Write, Edit, WebFetch | `docs/`, `plans/` |
| `rust-pipeline-engineer` | Ingest, normalisation, triage, bus producer. Throughput, back-pressure, checkpointing | All | `crates/` |
| `opencti-integrator` | STIX mapping, connector, deterministic IDs, feedback pull of indicators | All | `packages/`, `threat-intel/connector/`, `analysis/agents/` |
| `detection-engineer` | Writes fingerprints (JSON rules) and their TP/TN fixtures, maps to ATT&CK | Read, Edit, Write, Bash(eval) | `fingerprints/`, `fixtures/` |
| `ml-engineer` | Builds S1 models (ranking, anomaly, classifiers), calibration, ONNX export; S3 distillation (ADR 0008) | Read, Edit, Write, Bash | `analysis/ml/` |
| `detection-auditor` | Runs the eval harness, hunts false negatives, blocks Critical-recall regressions | Read, Grep, Bash(eval, tests) | nothing (reports only) |
| `adversary-emulator` | Red team: builds evasive variants of known attacks (obfuscated command lines, LOLBins, split sequences) and prompt-injection payloads in event fields | Read, Write | `fixtures/adversarial/` only |
| `contract-guardian` | Reviews any diff that touches the unified data model, its mirrors or the bus topology | Read, Grep, Bash(tests) | nothing |
| `security-reviewer` | Secrets, TLS, injection into query DSL, supply chain, PII in logs | Read, Grep, Bash(audit) | nothing |

Typical loop for a new detection: `detection-engineer` writes fingerprint + fixtures →
`adversary-emulator` adds evasions → `detection-auditor` runs the eval and reports the
precision/recall diff → `detection-engineer` iterates until the gates pass.

## Skills (`.claude/skills/<name>/SKILL.md`)

`ship` and `release-pr` are user-invoked only (`disable-model-invocation`), because they have side effects.

| Skill | What it does |
|---|---|
| `ship` | Branch off develop → baseline → tests first → work → verify → commit on green → merge to develop → re-verify → push |
| `release-pr` | Opens/updates the develop → main PR. Never merges: a human does |
| `new-scenario` | Authors a labelled synthetic scenario (log and/or internal events, entities, ground truth) with deterministic IDs and validation |
| `verify` | Runs every gate in both languages (fmt, clippy -D warnings, tests, ruff, mypy, pytest) and summarises failures |
| `new-fingerprint` | Scaffolds a fingerprint JSON rule with the required fields + TP/TN fixtures, validates technique IDs, runs the eval |
| `eval-detections` | Runs the harness on the branch and on `main`, prints the per-severity / per-technique diff table, flags gate failures |
| `eval-agents` | Evaluates the LLM analysts and guardrails: citation validity, injection ASR, contract adherence, stability, cost (plan 0003); stops if the runner is not built |
| `contract-change` | Walks the wire-contract checklist: Rust type, schema, Python mirror, fixture, version bump decision |
| `dataset-congruency` | For a new dataset only: redacts labels and targets, checks every record against the CloudEvents + OCSF base and its source's `data-model/v1` contract, resolves each inconsistency (fix the producer or extend the model, never loosen the base), writes `reports/data/schema-inconsistency-*.md` |
| `attack-lookup` | Maps a described behaviour to ATT&CK (sub-)techniques from a pinned, local ATT&CK STIX bundle (offline, reproducible) |
| `atlas-lookup` | MITRE ATLAS techniques, mitigations and case studies from the pinned, sha256-verified 2026.11 release (ADR 0007) |
| `stix-dry-run` | Renders the STIX bundle the publisher would send for a given UDM Incident, without calling OpenCTI |
| `local-stack` | Brings up OpenSearch + OpenCTI (docker compose), waits for health, seeds sample data and the ATT&CK dataset |
| `replay` | Replays a captured OpenSearch slice through the Rust pipeline and reports what would have been forwarded |
