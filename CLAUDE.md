# CLAUDE.md

@AGENTS.md

Everything above is shared with other agent tools. Below is specific to Claude Code.

## Claude Code setup
- **Rules**: `.claude/rules/*.md` are symlinks to `.agents/rules/` and load automatically by path.
  Edit the files in `.agents/rules/`, never the symlinks.
- **Area guides**: each area's `CLAUDE.md` imports its `AGENTS.md`.
- **Hooks** (`.claude/hooks/`):
  - `guard-main.sh` blocks commits, merges and pushes to `main`, and force-pushes or deletes of `develop`.
  - `guard-sensitive.sh` blocks a commit or push that would carry ground truth, label material (simulator
    seed, exact scenario times, indicators), secrets or key files (`scripts/check_sensitive.py`). A push is
    checked commit by commit, so a secret deleted in a later commit is still caught. It also blocks
    `git commit --no-verify`, `git add -f`, and commits while the repo's git hooks are off.
  - Every clone runs `git config core.hooksPath scripts/git-hooks` once: the pre-commit hook checks the
    exact index and the pre-push hook checks every commit being pushed.
  - `format.sh` formats `.rs` and `.py` files on write.
  - `validate-data.sh` validates canonical-model data on write. If it reports an error, fix the data before moving on.
- **Permissions**: `.env`, secrets and `**/restricted_ground_truth/**` (and the legacy spelling `**/ground_truth_restricted/**`) are denied. Do not work around them.

## Subagents (`.claude/agents/`)
The agent that writes a change never grades it. Reviewers are read-only.

| Agent | Makes / checks | Scope |
|---|---|---|
| `architect` | makes designs, ADRs, plans | `docs/`, `plans/` |
| `rust-pipeline-engineer` | makes | `crates/` |
| `opencti-integrator` | makes | `threat-intel/connector/`, `packages/sentinel-udm/` |
| `detection-engineer` | makes fingerprints + scenarios | `fingerprints/`, `siem/incoming/synthetic/` |
| `ml-engineer` | makes S1 models, S3 learning (ADR 0008) | `analysis/ml/` |
| `adversary-emulator` | makes evasive/injection scenarios | `siem/incoming/synthetic/adversarial/` |
| `detection-auditor` | checks: eval + completeness gates | read-only |
| `contract-guardian` | checks: canonical model, mirrors, bus topology | read-only |
| `security-reviewer` | checks: secrets, injection, LLM exposure, deps | read-only |

## Skills (`.claude/skills/`)

| Skill | Use |
|---|---|
| `/ship <task>` | Branch off develop → tests first → work → verify → commit on green → merge develop → push |
| `/release-pr` | Open or update the develop → main PR for human review (never merges) |
| `/verify` | All gates, with diagnosis |
| `/new-scenario` | Author labelled synthetic data and ground truth |
| `/new-fingerprint` | Fingerprint + scenario + eval |
| `/eval-detections` | Score predictions against ground truth and the develop baseline; gates |
| `/eval-agents` | Evaluate the LLM analysts and guardrails (plan 0003 §3b); gates |
| `/contract-change` | Change the canonical model or bus topology safely |
| `/dataset-congruency` | New datasets only: redact labels, check the CloudEvents + OCSF base and source contracts, write the inconsistency report |
| `/attack-lookup` | Offline ATT&CK lookup (pinned v20.1) |
| `/atlas-lookup` | Offline MITRE ATLAS lookup (pinned 2026.11) |
| `/stix-dry-run` | Show the STIX bundle an incident would produce |
| `/local-stack` | Run the Docker topology (ADR 0005) |
| `/replay` | Dry-run captured events through the pipeline |

Skills whose tooling is not built yet say so and stop. They never simulate results.
