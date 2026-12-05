---
paths:
  - "docs/**"
  - "plans/**"
  - "README.md"
  - "**/AGENTS.md"
  - "**/CLAUDE.md"
  - ".agents/**"
  - ".claude/agents/**"
  - ".claude/skills/**"
---

# Docs, plans and agent-configuration rules

## Where things go
- `docs/adr/NNNN-*.md`: decisions that stand (Status, Date, Context, Decision, Consequences).
  Superseding an ADR means a new ADR that says so; never rewrite history in place.
- `plans/NNNN-*.md`: work about to happen (Goal, Scope, Design summary, Work breakdown with owner
  agent and proving test, Gates, Status). Update Status as work lands.
- `docs/architecture.md` describes what exists now. Keep it true.
- `docs/product/`: the product track. External claims carry an evidence level (L0–L6, its
  competency standard); ideas move through readiness levels R0–R4 in its register. No market
  figures, prices, customer or partner names in git.

## Claims are checked
- Every standard, ID or version cited is checked against the pinned source: ATT&CK via
  `/attack-lookup`, ATLAS via `/atlas-lookup`, OCSF via `scripts/check_ocsf_profile.py`. No IDs from memory.
- Status sections are honest: say what is built, what is planned and what is not started.
  Never describe planned tooling as if it runs.
- Third-party names (datasets, tools, benchmarks) are named accurately. If unsure of a detail, leave it out.

## Agents and skills
- Canonical rules live in `.agents/rules/`; `.claude/rules/` holds symlinks only. A new rule needs
  its symlink, an entry in `AGENTS.md` and in `.agents/README.md`.
- An agent file names its scope (paths it may write), the rules it follows, and who checks its
  work. Makers never grade their own work; checkers are read-only.
- A skill whose tooling does not exist yet says so and **stops**. It never simulates output.
- No secrets, real hostnames, customer data or model identifiers in docs, rules, agents or skills.

## Style
- Plain, short sentences. One term per concept (e.g. "incident bundle", "fingerprint", "stage S0",
  "inner loop"). Qualify "stage" (S0–S3, pipeline step, dead-letter, bus); "loop" means only the
  detection loops of ADR 0010.
- Tables for mappings and checklists; code blocks for commands that actually run.
