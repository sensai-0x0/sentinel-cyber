---
name: eval-detections
description: Measure detection quality - precision, recall and F1 per severity class and per ATT&CK technique on the labelled fixture corpus, comparing the current branch with develop, and enforce the gates (Critical recall 100%, no High-precision regression).
argument-hint: "[--technique T1234.001]"
allowed-tools: Bash(git:*), Bash(cargo:*), Read, Grep, Glob
---

# Evaluate detections

**Precondition:** the eval harness (planned: `cargo run -p sentinel-eval -- fixtures/`, emitting
JSON metrics) must exist. If it does not, say exactly that, offer to have `architect` design it,
and stop. **Never estimate or invent metrics.**

1. Run the harness on the current branch: `cargo run -q -p sentinel-eval -- fixtures/ --json $ARGUMENTS`.
2. Run it on develop in a temporary worktree: `git worktree add /tmp/sentinel-eval-base origin/develop`,
   run the same command there, then `git worktree remove /tmp/sentinel-eval-base`.
3. Print one table per severity (rows: critical, high, medium, low; columns: precision, recall,
   F1, support, Δ vs develop), and a per-technique recall table for any technique whose recall changed.
4. List every fixture whose outcome changed (newly missed / newly caught / severity changed).
5. Gates:
   - Critical recall < 100% → **FAIL**, list the missed fixtures.
   - High precision lower than develop → **FAIL**.
   - Otherwise **PASS** (note any per-technique drops).
