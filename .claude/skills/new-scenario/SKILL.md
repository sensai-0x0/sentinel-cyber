---
name: new-scenario
description: Author a labelled synthetic scenario (raw log events and/or internal UDM events, entities, optional intel, and ground truth) under siem/incoming/synthetic/, with deterministic IDs and full validation. Use when adding test data for a detection, an evasion, or a benign look-alike.
argument-hint: "<story, e.g. 'kerberoasting from a workstation followed by DCSync'>"
allowed-tools: Read, Write, Edit, Grep, Glob, Bash(python3 -I scripts/*:*), Bash(cargo run -q -p sentinel-eval:*), Bash(python3 -I scripts/attack_lookup.py:*), Bash(scripts/fetch-attack.sh:*)
---

# New synthetic scenario: $ARGUMENTS

Read `siem/incoming/README.md` and `.claude/rules/data.md`. Use the reference
`scripts/synthetic/reference_scenario.py` and its output as the template.

1. **Story.** Write the attack as a timeline: host, user, process, network and intel, step by step.
   Map each step with `attack-lookup` (and `atlas-lookup` for AI-targeted steps). Add at least one **benign look-alike** (same tool or
   behaviour, legitimate context) and optionally neutral context events.
2. **Choose inputs.** Raw records (CloudEvents `RawRecord`s with source-native `data`; exercise
   normalisation; the source and event IDs must be in `siem/config/sources.yaml`), OCSF events
   (exercise detection directly), or both, linked by `metadata.original_event_uid`. If both,
   the events must be exactly what the normaliser produces.
3. **Generate, don't hand-type IDs.** Write a small generator at
   `scripts/synthetic/<scenario-name>.py` that imports `udm_ids`, following the reference
   generator, and run it with `python3 -I`. This keeps the scenario reproducible.
4. **Write order**: entities → raw → events → indicators → `scenario.json` last. The validation
   hook checks each file as it lands, then the whole scenario once `scenario.json` exists.
5. **Ground truth.** `expected_incidents` lists *every* attack event (`event_refs` or
   `raw_refs`) and every entity, the full technique list, and `ordered: true` if order matters; `min_severity_id` (4/5) is
   what an analyst would demand. `benign_refs` lists the look-alikes.
6. **Validate**: `cargo run -q -p sentinel-eval -- validate siem/incoming/synthetic/scenarios/<name>`
   must be clean, and so must `python3 -I scripts/check_ocsf_profile.py <dir>`. Run the generator twice and confirm nothing changes.
7. **Report** the timeline, technique mapping, file counts, and anything the scenario is
   designed to catch (e.g. "the logon is low-severity alone and must still be carried").
