---
name: new-fingerprint
description: Scaffold a new attack fingerprint mapped to MITRE ATT&CK with its required true-positive, true-negative and evasion fixtures, then evaluate it. Use when adding a detection.
argument-hint: "<behaviour to detect, e.g. 'procdump dumping lsass'>"
---

# New fingerprint: $ARGUMENTS

Follow `.claude/rules/detection-engineering.md`. The rule format is JSON (plan 0007 §4.4). If
`fingerprints/` or `fingerprints/rule.schema.json` does not exist yet, **say so and stop**: the
library is bootstrapped by plan 0007 phase P0 (`fingerprints/README.md` pinning ATT&CK v20.1 and
ATLAS 2026.11, and the rule schema). Do not invent the schema here.

1. **Map it.** Use the `attack-lookup` skill. Choose the most specific sub-technique, and list
   any secondary techniques. For AI-related behaviour (ADR 0007 §3), also map to ATLAS with
   `atlas-lookup`; a finding may carry both families.
2. **Choose the layer**: atomic, behavioural, sequence, or statistical (cheapest that is reliable),
   and its cascade stage (ADR 0008): say whether it is a **Critical floor** (never auto-downgraded).
3. **Scenario first**, with the `new-scenario` skill: the attack as a SIEM would record it,
   the closest benign look-alike in `benign_refs`, and at least one evasion variant (or hand
   that to `adversary-emulator`).
4. **Fingerprint** at `fingerprints/rules/<layer>/<id>.json`, valid against
   `fingerprints/rule.schema.json` (plan 0007 §4.4 has the full field and operator tables):
   ```json
   {
     "id": "fp-<tactic>-<short-name>",
     "version": 1,
     "layer": "behavioural",
     "title": "What it detects, in a few words",
     "description": "Why this confidence; known false-positive sources.",
     "attack": [{ "technique": "T1003.001", "tactic": "TA0006" }],
     "confidence": 85,
     "severity_floor": "high",
     "references": ["https://attack.mitre.org/techniques/T1003/001/"],
     "match": { "class": "process_activity", "activity": ["open"], "all": [] },
     "step_only": false
   }
   ```
   `layer` is `atomic`, `behavioural`, `sequence` or `statistical`; `confidence` is 0 to 100;
   `severity_floor` is never forwarded below when matched. Bump `version` on any logic change.
   Run `scripts/verify.sh data` (the `fingerprints` gate) before evaluating.
5. **Evaluate** with the `eval-detections` skill, then hand to `detection-auditor` for the verdict.
   Fixtures must cover the edge-case classes in plan 0003 §2 that apply (`.agents/rules/evals.md`).
