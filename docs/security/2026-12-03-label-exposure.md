# Security record: restricted ground truth in public git history

- Status: Closed: accepted as permanently public, dataset retired, controls in place
- Opened: 2026-12-04 (found in session S-0004) · Closed: 2026-12-04
- Decision: owner, 2026-12-04: accept the exposure and record it; no history rewrite
- Severity: Medium for evaluation integrity; no credentials or real data involved

This record states what happened and what holds now. It does not quote the exposed file. The
seed and labels stay label material even though they are public.

## What happened
Commit `cebc853` (2026-12-03 13:13Z) added
`simulator/sentinel_event_logs_dataset/ground_truth_restricted/ground_truth.json` to `main`. The
file held the scenario labels and a 5-digit prototype seed for the 604,800-event dataset in that
folder. Ground truth must only live on the restricted volume (`AGENTS.md`, invariant 10).

Commit `3edcddb` (2026-12-03 13:58Z) removed the file from the tree but not from history. Both
commits are on `main` and `develop`.

## Exposure
- The repository is **public**. Anyone can read the file at `cebc853`.
- GitHub keeps `refs/pull/1/head` to `refs/pull/5/head`. They are read-only and contain the commit.
  A commit also stays fetchable by its SHA after a rewrite until GitHub collects it.
- So a history rewrite cannot make the file private again. The labels are permanently public.

## Impact
- **Evaluation integrity.** A detector could be tuned to the public labels, knowingly or not. Any
  score on that dataset would then measure memory, not detection.
- **No live secret.** The current simulator requires a 64-bit seed from `SENTINEL_SIM_SEED` and
  rejects the prototype seed. The evaluation corpus is `siem/incoming/synthetic/`, which never used
  this dataset.
- **No real data.** Every record, identity and indicator in the dataset is synthetic.

## Why no history rewrite
- It would not remove the file (see Exposure).
- It would force-push `main` and `develop`, which `AGENTS.md` forbids and `guard-main.sh` blocks,
  and it would rewrite every SHA that PR #5 and the working log cite.
- Retirement already removes the only harm: the dataset no longer counts as evidence.

## Controls now in place
| Control | Where | Since |
|---|---|---|
| The dataset is retired, in prose and in machine-readable form (`"status": "retired"`) | `simulator/sentinel_event_logs_dataset/README.md`, `metadata/dataset-manifest.json` | `d70c04d` |
| A committed seed or label set retires its dataset | `.agents/rules/simulator.md`, `docs/developer/data-pipeline-and-datasets.md` | `d70c04d`, `c49c5ec` |
| Ground truth, seeds, scenario times, indicators, secrets and key files are refused in every tracked file | `scripts/check_sensitive.py` in `verify.sh` | `d70c04d`, `3d2b6ce` |
| The same check runs on the exact index before a commit, on every commit before a push, and as a Claude hook | `scripts/git-hooks/pre-commit`, `pre-push`; `.claude/hooks/guard-sensitive.sh` | hook `d70c04d`; git hooks `3d2b6ce`; pre-push runs since `fea71a4` |
| Seeds come only from the environment, are 64-bit, and never appear in `repr()`, dumps or errors | `simulator/emitter/config.py` (seed in [2^32, 2^64)), `simulator/tests/test_secret_plan.py` | S-0006 |
| The harness loads only `scenario.json` directories, so it cannot score against this dataset | `crates/sentinel-eval` | before the exposure |

## Residual risk
- The labels stay public. The controls above make them worthless for evaluation, so nothing more
  is needed.
- Each clone keeps the file in its history. That is accepted for the same reason.

## Reopen if
- Anything evaluates against `simulator/sentinel_event_logs_dataset/`.
- Any real, non-synthetic data is found in the exposed commit.
- A future dataset's seed or labels reach a tracked file. That one is retired the same way, and
  gets its own record.
