---
paths:
  - "fingerprints/**"
  - "siem/incoming/synthetic/**"
  - "crates/sentinel-correlate/**"
  - "crates/sentinel-fingerprint/**"
  - "crates/sentinel-core/src/**"
---

# Detection engineering rules

Accuracy is the product. Every change to triage or fingerprinting is measured, not eyeballed.

## Fingerprint model
A fingerprint is a versioned, declarative definition (one JSON rule per file at
`fingerprints/rules/<layer>/<id>.json`, valid against `fingerprints/rule.schema.json`; plan 0007
§4.4, checked by the `fingerprints` gate) that maps
observable features to one or more MITRE ATT&CK techniques. Four layers, cheapest first:

1. **Atomic** — exact IOC match (hash, IP, domain, JA3/JA4) against intel pulled back from
   OpenCTI. O(1) lookups; refreshed on a schedule.
2. **Behavioural** — field predicates over one normalised event (Sigma-like). Each maps to a
   technique ID and carries a base confidence.
3. **Sequence** — ordered technique chains per entity (host, user, session) inside a time
   window, e.g. `T1059 → T1003.001 → T1021.002` in 15 min. Progression along the kill chain
   raises severity.
4. **Statistical** — rarity/anomaly scores. Advisory only: may raise confidence, can never
   produce a Critical on its own.

Every fingerprint has: `id`, `version`, `attack` (technique IDs), `confidence`, `severity_floor`,
`description`, `references`, and **at least one true-positive and one true-negative example** in a
scenario under `siem/incoming/synthetic/scenarios/`.

## Scoring
- Severity is a pure function of: rule severity, asset criticality, fingerprint confidence,
  sequence progression and intel corroboration. Keep it in `sentinel-core`.
- **Monotonic**: adding evidence never lowers severity. Property-test it.
- **Explainable**: each contributing factor appends a human-readable `triage_reasons` entry.

## Evaluation
- The labelled corpus is the scenarios in `siem/incoming/synthetic/` (UDM `Scenario` ground truth).
  The harness is `sentinel-eval` (`validate`, `score`).
- A triage change ships with the eval diff: precision/recall/F1 per severity class and per
  technique, before vs after.
- Hard gates: **Critical recall = 100%**; **completeness = 100%** (every expected event, entity
  and technique inside the matched incident, in order where `ordered`); zero integrity violations;
  zero benign leakage; High precision must not regress against the develop baseline.
- **Nothing left behind**: correlation closes every incident under reference. A step that is
  low-severity on its own stays a member of a high-severity chain.
- A false negative found in production becomes a synthetic scenario before it becomes a fix.

## ATT&CK hygiene
- Use sub-technique IDs where they exist (`T1003.001`, not `T1003`).
- Pin the ATT&CK version the library targets; note it in `fingerprints/README.md`.
