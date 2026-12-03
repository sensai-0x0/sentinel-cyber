---
name: eval-detections
description: Measure detection quality and completeness on the synthetic scenarios - precision, recall and F1 per severity, recall per ATT&CK technique, and "nothing left behind" coverage of events, entities and the TTP chain - comparing against a develop baseline and enforcing the gates.
argument-hint: "[--predictions <incidents.ndjson>]"
allowed-tools: Bash(git:*), Bash(cargo:*), Bash(jq:*), Read, Grep, Glob
---

# Evaluate detections

The harness is `sentinel-eval score`. It scores **predicted incidents** against the scenarios'
ground truth, and contains no detector of its own.

## 1. Get predictions
- If `$ARGUMENTS` names a predictions file, use it.
- Else, if the pipeline can replay (`cargo run -q -p sentineld -- replay --help` succeeds), run it
  over the scenarios: `cargo run -q -p sentineld -- replay --dry-run siem/incoming/synthetic --out <tmp>/incidents.ndjson`.
- Otherwise **stop**: say the detection pipeline is not built yet, so there is nothing to score.
  Never write predictions by hand, and never estimate metrics.

## 2. Baseline from develop
In a temporary worktree (`git worktree add <tmp>/base origin/develop`), produce predictions the
same way, then score them with `--out <tmp>/baseline.json`. Remove the worktree afterwards. If
develop cannot produce predictions, skip the baseline and say so.

## 3. Score the branch
```
cargo run -q -p sentinel-eval -- score --scenarios siem/incoming/synthetic \
  --predictions <predictions> --baseline <tmp>/baseline.json --out <tmp>/report.json
```

## 4. Report
- Severity table: precision, recall, F1, support, and Δ vs baseline.
- Per-technique recall, listing only techniques whose recall changed or is below 1.0.
- **Completeness** for each detected expected incident: event, entity and technique coverage,
  and chain order. Name every missing ID.
- Benign leakage and integrity violations, with IDs.
- Gate verdict: PASS, or FAIL with every failed gate. The exit code is authoritative (0 pass, 1 fail).
