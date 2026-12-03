# Proposed agents and skills (not yet created)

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
| `architect` | Designs cross-boundary changes, writes ADRs, splits work into tasks for the others | Read, Grep, Glob, WebFetch | `docs/` |
| `rust-pipeline-engineer` | Ingest, normalisation, triage, bus producer. Throughput, back-pressure, checkpointing | All | `crates/` |
| `opencti-integrator` | STIX mapping, connector, deterministic IDs, feedback pull of indicators | All | `python/` |
| `detection-engineer` | Writes fingerprints (YAML) and their TP/TN fixtures, maps to ATT&CK | Read, Edit, Write, Bash(eval) | `fingerprints/`, `fixtures/` |
| `detection-auditor` | Runs the eval harness, hunts false negatives, blocks Critical-recall regressions | Read, Grep, Bash(eval, tests) | nothing (reports only) |
| `adversary-emulator` | Red team: builds evasive variants of known attacks (obfuscated command lines, LOLBins, split sequences) and prompt-injection payloads in event fields | Read, Write | `fixtures/adversarial/` only |
| `contract-guardian` | Reviews any diff that touches `TriagedAlert`, the schema or the Python mirror | Read, Grep, Bash(tests) | nothing |
| `security-reviewer` | Secrets, TLS, injection into query DSL, supply chain, PII in logs | Read, Grep, Bash(audit) | nothing |

Typical loop for a new detection: `detection-engineer` writes fingerprint + fixtures →
`adversary-emulator` adds evasions → `detection-auditor` runs the eval and reports the
precision/recall diff → `detection-engineer` iterates until the gates pass.

## Skills (`.claude/skills/<name>/SKILL.md`)

| Skill | What it does |
|---|---|
| `verify` | Runs every gate in both languages (fmt, clippy -D warnings, tests, ruff, mypy, pytest) and summarises failures |
| `new-fingerprint` | Scaffolds a fingerprint YAML with the required fields + TP/TN fixtures, validates technique IDs, runs the eval |
| `eval-detections` | Runs the harness on the branch and on `main`, prints the per-severity / per-technique diff table, flags gate failures |
| `contract-change` | Walks the wire-contract checklist: Rust type, schema, Python mirror, fixture, version bump decision |
| `attack-lookup` | Maps a described behaviour to ATT&CK (sub-)techniques from a pinned, local ATT&CK STIX bundle (offline, reproducible) |
| `stix-dry-run` | Renders the STIX bundle the publisher would send for a given `TriagedAlert`, without calling OpenCTI |
| `local-stack` | Brings up OpenSearch + OpenCTI (docker compose), waits for health, seeds sample data and the ATT&CK dataset |
| `replay` | Replays a captured OpenSearch slice through the Rust pipeline and reports what would have been forwarded |
