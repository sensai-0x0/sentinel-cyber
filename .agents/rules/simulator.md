---
paths:
  - "simulator/**"
  - "scripts/synthetic/**"
---

# Simulator rules (the emitter; ADR 0005, `docs/emitter-structure.md`)

The simulator is the organisation under attack. Its value is realism that is reproducible and
labelled, without ever leaking the labels.

## Determinism
- One seed drives the world, the generators and the scheduler. All time comes from the simulation
  clock, never the wall clock. Same seed, byte-identical output (tested).
- IDs are deterministic (`udm_ids`). Regeneration of committed data is a gate (`synthetic repro`).

## Realism
- Emit **source-native** records (Sysmon, Windows Security, CloudTrail, proxy, AI gateway, …) as a
  real collector would. Never emit pre-normalised OCSF: normalisation is the code under test.
- Benign activity outnumbers attacks by realistic ratios, and includes look-alikes (admin tools,
  installers, scanners, IT automation, developers calling model APIs).
- Attacks follow ATT&CK and ATLAS procedures, ideally sourced from Atomic Red Team or CTID
  emulation plans, with realistic timing (including slow and machine-speed variants).
- Include the edge cases in plan 0003 §2: gaps, duplicates, skew, late and out-of-order events,
  malformed and oversized fields.

## Safety
- Reserved names (`*.example`, `*.corp.example`), RFC 5737 IPs and fake hashes only. No real people,
  organisations or malware. Injection payloads are inert text.
- `origin` is always `synthetic`.

## Labels
- Ground truth is written only to `data/restricted_ground_truth/`. It never goes on the bus, never
  appears in emitted records (no tell-tale names, comments or fields), and is never readable by the
  pipeline or analysis containers.
- Every ground-truth reference resolves to an emitted record (tested).
