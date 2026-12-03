---
name: ship
description: One-shot delivery of a change. Branch off develop, run the baseline tests, write the tests, do the work, test the code, commit only if everything passes, merge into develop and push develop. Never touches main.
argument-hint: "[feat|fix|chore|docs|test|refactor:] <what to build>"
disable-model-invocation: true
allowed-tools: Read, Grep, Glob, Edit, Write, Bash(git:*), Bash(scripts/verify.sh:*), Bash(cargo:*), Bash(uv:*), Bash(python3 -I scripts/attack_lookup.py:*), Bash(scripts/fetch-attack.sh:*)
---

# /ship: branch → baseline → tests → work → verify → commit → merge → push

Task: **$ARGUMENTS**

Work through the steps in order. **Stop and report** at any step marked STOP. Do not improvise
around a failure. Main is never touched: it changes only through a PR a human merges (`/release-pr`).

## 0. Preflight
- `git status --porcelain` must be empty. If not: STOP and ask whether to stash or commit the changes first.
- `git fetch origin develop`. If `origin/develop` does not exist: STOP. The repo is not set up for this flow.
- Work out the type and slug. The type comes from the prefix in the task (`feat:`, `fix:`, …; default
  `feat`). The slug is kebab-case, ≤ 40 chars, from the task, e.g. `feat/rabbitmq-publisher-confirms`.

## 1. Branch
`git switch -c <type>/<slug> origin/develop`

## 2. Baseline
Run `scripts/verify.sh`. If it fails before you have changed anything: STOP. Report the
failing gates as pre-existing, because building on red hides regressions.

## 3. Tests first
- Decide which areas the task touches and read the matching rules in `.claude/rules/`.
- Write the tests that define "done": unit/integration tests, contract tests, or synthetic
  scenarios for detection work.
- Run them and confirm they **fail for the reason you expect**. A new test that passes before
  the change proves nothing; fix the test.

## 4. Work
Implement the smallest change that makes the tests pass. For substantial work, delegate to the
owning agent and give it the task, the tests, and the files:
- Rust in `crates/` → `rust-pipeline-engineer`
- Python (`packages/`, `threat-intel/connector/`, `analysis/agents/`) → `opencti-integrator`
- `fingerprints/`, `siem/incoming/synthetic/` → `detection-engineer`
- Crosses a boundary and no plan exists yet → `architect` first

## 5. Verify
- Run `scripts/verify.sh` until all gates pass. **Never** delete, skip, `#[ignore]`, `xfail`
  or loosen a test or lint to get to green.
- Then run the reviewers the change calls for, in parallel:
  - touches `schemas/`, `sentinel-core/src/udm`, `sentinel-bus`, `udm.py`, `integrity.py`, `bus.py` → `contract-guardian`
  - touches `fingerprints/`, synthetic scenarios, correlation, triage or scoring → `detection-auditor`
  - adds dependencies, or touches I/O, credentials or LLM calls → `security-reviewer`
  - touches analysts, prompts, model IDs, budgets or guardrails in `analysis/` → `/eval-agents`, then `detection-auditor`
  - touches models or features (`analysis/ml/`, `sentinel-score`) → `detection-auditor` (plan 0003 suite)
- Address every `CHANGES REQUIRED` / `FAIL`, then re-run verify.
- If still red after three fix attempts: STOP. Leave the branch uncommitted and report what is failing and why.

## 6. Commit (only on green)
- `git add` the specific files (no `git add -A` of unknown files; check `git status` for strays and secrets).
- Conventional commit: `<type>(<scope>): <summary>`, then a body saying **why**, which gates
  passed, and which reviewers approved. Follow any commit trailer conventions already in this repo's history.

## 7. Merge into develop
```
git fetch origin develop
git switch develop
git merge --ff-only origin/develop        # sync local develop
git merge --no-ff <type>/<slug> -m "Merge <type>/<slug> into develop"
```
- On a merge conflict: `git merge --abort`, switch back to the feature branch, STOP, and report the conflicting files.
- Run `scripts/verify.sh` **on develop after the merge**. If it fails, undo the local merge with
  `git reset --keep ORIG_HEAD`, switch back to the feature branch, STOP and report.

## 8. Push
- `git push origin develop`. On a network error, retry up to 4 times with backoff (2s, 4s, 8s, 16s).
- If the push is rejected because develop moved: go back to step 7. Never force-push.
- `git branch -d <type>/<slug>` (safe delete; it is merged).

## 9. Report
Branch name, merge commit SHA, tests added, gate results, reviewer verdicts, and one line:
"develop is ahead of main by N commits; run `/release-pr` when you want a human to review a release."
