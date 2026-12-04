# ADR 0013: Fingerprint rule format v1: per-step ATT&CK binding, sequence keys, lock scope, unpublished notes

- Status: Proposed (2026-12-04). It becomes Accepted when the lead merges `docs/plan-0007-p2-format`.
- Date: 2026-12-04
- Context docs: ADR 0006 (canonical model), ADR 0008 (hybrid cascade), ADR 0009 (pipeline runtime),
  `plans/0007-rust-pipeline-service.md` §4.4, §4.6, §4.7 (the design and work), the detection-auditor
  review of the P0 library (findings H6 and M11)
- Numbering: 0011 and 0012 are reserved by another branch.

## Context
Plan 0007 P2 builds the Rust loader for the stage-S0 fingerprint rules. Its types are
`#[serde(deny_unknown_fields)]`, and finding IDs include `(fingerprint id, version)`. Once P2 and the
library are merged, renaming a field or changing what a version means costs a coordinated change in
the schema, the gate, the loader, every rule and the version lock, and it re-keys findings and
incidents. The P0 library audit left these questions open:

- A sequence finding's techniques all get the first step's time. The chain's technique-ID tie-break
  then orders the reference chain T1021.002 > T1078.002 > T1569.002, so `sentinel-eval`'s `in_order`
  check fails. The golden example already disagrees with §4.7.
- The sequence key is one observable name (`device.hostname`), so three unrelated steps on one host
  complete the chain. The same entity type sits under different observable names by class (`user`
  in authentication, `actor.user` in SMB activity).
- `atomic.indicator_types` holds STIX cyber-observable types, which collides with STIX 2.1
  `indicator.indicator_types`. Every IP indicator becomes T1071.001 at High.
- The lock hash covers `title`, `description` and `references`, so a typo fix mints new finding and
  incident IDs.
- `description` reaches OpenCTI, and the P0 rules put evasion and false-positive notes there.
- The known-threat catalogue (`schemas/threats/known-threats.v1.json`) and the library disagree.

## Decision

### 1. ATT&CK entries in a sequence rule are bound to steps
- In a sequence rule, every `attack` entry carries `step`: the 0-based index into `sequence.steps`.
  It is required there and forbidden in other layers. Every step has at least one entry.
- The sequence finding carries the binding on the wire through an existing OCSF field:
  `finding_info.related_events[i]` is step *i*'s event, and its `attacks` are the entries bound to
  step *i*. `finding_info.attacks` is their union. OCSF 1.10.0 `related_event` has `attacks`, and the
  schema and both mirrors already carry it, so this is **not** a contract change.
- The chain derives `first_seen` and `last_seen` for a technique from the events bound to it. When no
  related event of a finding carries `attacks` (atomic and behavioural findings), all of the
  finding's events count, as today.
- The chain is sorted by `(first_seen, step rank, technique ID)`. Step rank is the smallest step
  index among sequence bindings whose event time equals `first_seen`, and 0 when there is none. Steps
  that share a millisecond keep the rule's order.

### 2. Sequence keys: one partition entity, per-step observables, join variables
- `sequence.by` names an **entity type** (`host`, `user`, ...). It is the partition: all state is
  per (rule, entity).
- Each step names its own `key`: the **observable name** in that step's event that resolves to an
  entity of type `by`. Entity type and observable name are not interchangeable, because the same
  entity sits under different names by class.
- Each step may bind **join variables**: `join: { "<name>": "<field path>" }`. Every step that binds
  a name must agree on its value: `equals_ci` for strings, equality for integers. A name bound by
  only one step is a load error. A step whose join field is absent or empty cannot fill that step.
- Multi-key is "one partition plus joins", never a composite partition. Some steps have no user or
  session (a Windows 7045 service install has neither), so a composite key would drop them.
- The reference sequence is partitioned by host and joins steps 0 and 1 on the logon session (4624
  `TargetLogonId` = 5140 `SubjectLogonId`). The normaliser maps these to OCSF `session.uid` and
  `actor.session.uid`.

### 3. Atomic rules: `observable_types`, indicator filters, techniques from the rule
- `atomic.indicator_types` is renamed `observable_types`. The name `indicator_types` is not used
  anywhere in the rule format.
- Optional rule filters: `min_confidence` (0..=100) and `kill_chain_phases` (the indicator must
  share at least one phase).
- Always enforced by the matcher, never optional:
  - validity by **event time**: `valid_from` ≤ time < `valid_until`;
  - the indicator's origin equals the event's origin;
  - indicators that are revoked, or whose STIX `indicator_types` include `benign`, never match.
- In v1 a finding's techniques come only from the reviewed rule. Indicator ATT&CK references are not
  copied into the chain, because the runtime cannot check that an ID exists or which tactic it has,
  and intel can be wrong or poisoned. The fix for "every IP is T1071.001" is scoping:
  `fp-c2-indicator-ip` matches only indicators in the `command-and-control` phase.

### 4. The lock hash covers logic, not documentation
- The hash is SHA-256 over the canonical JSON of the rule **without** its top-level `title`,
  `description`, `references` and `notes`. Everything else is hashed, so a new field counts as logic
  unless this list grows. Editing a documentation field needs review but no version bump.
- Canonical JSON:
  - UTF-8 with no BOM, no insignificant whitespace, and separators `,` and `:`;
  - object keys sorted by Unicode code point, which Rust sorts explicitly rather than relying on
    `serde_json::Map` order (the `preserve_order` feature can be unified in from any crate);
  - a duplicate key anywhere is an error;
  - numbers are integers within i64, written as the shortest decimal;
  - strings escape only `"`, `\` and U+0000–U+001F: `\b \f \n \r \t` in short form, others as
    lowercase `\u00xx`, with all other characters written raw;
  - a lone surrogate is an error;
  - defaults are not filled in, so the schema makes every defaulted key required (today
    `step_only`).

### 5. Engineering notes live in `notes`, which is never published
`notes` is an optional closed object with arrays of non-empty strings: `false_positives`,
`evasions` and `limits`. The loader parses it and drops it. It never reaches a finding, bundle, log,
metric or OpenCTI. `title` and `description` say what the rule detects, for an analyst, and nothing
about how to evade it.

### 6. The known-threat catalogue is retired in favour of the library
The library (`fingerprints/rules/**`) is the single source of fingerprint IDs, techniques and floors.
The steps:
- In P2, the catalogue entries that have JSON rules leave the catalogue, the Rust enum and the Python
  enum.
- `fp-pers-suspicious-service-install` becomes a JSON rule under the same ID.
- From P2, a gate keeps the catalogue and the library disjoint.
- In P10, each remaining stub becomes a JSON rule. When the catalogue is empty, it is deleted.

## Consequences
- The P0 library changes before it merges: the schema, the gate, the sequence rule, the atomic rule,
  the README, the lock and `coverage.json`. The golden example
  (`scripts/synthetic/reference_scenario.py`) gains per-step `related_events[].attacks`, and its
  chain times become distinct. Expected incidents in the ground truth do not change.
- A small normaliser change maps the Windows logon IDs to OCSF session fields before P3.
- Sequence state is keyed by join values under each partition entity. The P3 caps and chaff tests
  cover that.
- Pre-P2 rule IDs stay version 1, because the library has not been merged. After merge, any hashed
  change bumps the version.
- Deferred: techniques derived from indicators (open question 18), and a per-step maximum gap for
  steps without join variables (open question 19).
