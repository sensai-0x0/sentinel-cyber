---
name: new-fingerprint
description: Scaffold a new attack fingerprint mapped to MITRE ATT&CK with its required true-positive, true-negative and evasion fixtures, then evaluate it. Use when adding a detection.
argument-hint: "<behaviour to detect, e.g. 'procdump dumping lsass'>"
---

# New fingerprint: $ARGUMENTS

Follow `.claude/rules/detection-engineering.md`. If `fingerprints/` does not exist yet, create
`fingerprints/README.md` stating the ATT&CK version (from `scripts/fetch-attack.sh`) and the YAML
format below, as the first fingerprint commit.

1. **Map it.** Use the `attack-lookup` skill. Choose the most specific sub-technique, and list
   any secondary techniques. For AI-related behaviour (ADR 0007 §3), also map to ATLAS with
   `atlas-lookup`; a finding may carry both families.
2. **Choose the layer**: atomic, behavioural, sequence, or statistical (cheapest that is reliable),
   and its cascade stage (ADR 0008): say whether it is a **Critical floor** (never auto-downgraded).
3. **Scenario first**, with the `new-scenario` skill: the attack as a SIEM would record it,
   the closest benign look-alike in `benign_refs`, and at least one evasion variant (or hand
   that to `adversary-emulator`).
4. **Fingerprint** at `fingerprints/<layer>/<id>.yaml`:
   ```yaml
   id: fp-<tactic>-<short-name>-NNN
   version: 1
   layer: behavioural            # atomic | behavioural | sequence | statistical
   attack: [T1003.001]
   confidence: 0.85              # 0..1, justified in description
   severity_floor: high          # never forwarded below this when matched
   description: >
     What it detects, why this confidence, known false-positive sources.
   references: [https://attack.mitre.org/techniques/T1003/001/]
   match: {}                     # layer-specific predicate/sequence definition
   ```
5. **Evaluate** with the `eval-detections` skill, then hand to `detection-auditor` for the verdict.
   Fixtures must cover the edge-case classes in plan 0003 §2 that apply (`.agents/rules/evals.md`).
