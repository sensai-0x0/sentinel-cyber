# ADR 0013: Fingerprint rule format v1: per-step ATT&CK binding, sequence keys, lock scope, unpublished notes

- Status: Accepted (2026-12-04). The lead merged `docs/plan-0007-p2-format` into develop at `c2f8b0a`
  and confirmed the status on 2026-12-04. Decided, not built: P0b applies D1–D7 to the library, and
  P2/P3 build them (plan 0007).
- Date: 2026-12-04 (revised the same day after the contract-guardian and detection-auditor reviews)
- Context docs:
  - ADR 0006 (canonical model), ADR 0008 (hybrid cascade), ADR 0009 (pipeline runtime);
  - ADR 0011 (normalising what the source does not say) and ADR 0012 (observable types, and entity
    type derived from (`name`, `type_id`));
  - `plans/0006-source-normalisation-layer.md` (step C: the unmapped-key escaping of decision 9, and
    the session mapping in step C3);
  - `plans/0007-rust-pipeline-service.md` §4.4, §4.6 and §4.7 (the design and work);
  - the detection-auditor review of the P0 library (findings H6 and M11).

## Context
Plan 0007 P2 builds the Rust loader for the stage-S0 fingerprint rules. Its types are
`#[serde(deny_unknown_fields)]`, and finding IDs include `(fingerprint id, version)`. P0 has merged
the library at version 2, with a lock checked against a git baseline. From here, renaming a field or
changing what a version means costs a coordinated change: the schema, the gate, the loader, every
rule and the lock all move together, and findings and incidents are re-keyed. The P0 audit left
these questions open:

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
  step *i*.
  - `finding_info.attacks` is exactly the union of the `related_events[].attacks`.
  - Atomic and behavioural findings leave `related_events[].attacks` absent.
  - OCSF 1.10.0 `related_event` has `attacks`, and the schema and both mirrors already carry it, so
    this is **not** a contract change.
- The chain derives `first_seen` and `last_seen` for a technique from the events bound to it. When no
  related event of a finding carries `attacks` (atomic and behavioural findings), all of the
  finding's events count, as today.
- The chain is sorted by `(first_seen, step rank, technique ID)`. Step rank is the smallest step
  index among sequence bindings whose event time equals `first_seen`, and 0 when there is none. Steps
  that share a millisecond keep the rule's order.
- Within one match, an event fills at most one step. The same event can still fill a step of a
  different match, such as a second PsExec in the same session, so nothing is left behind.

### 2. Sequence keys: one partition entity, per-step observables, join variables
- `sequence.by` names an **entity type** (`host`, `user`, ...). It is the partition: all state is
  per (rule, entity).
- Each step names its own `key`: the **observable name** in that step's event whose entity type is
  `by`.
  - Entity type and observable name are not interchangeable, because the same entity sits under
    different names by class.
  - Both the load check and the runtime resolution use `sentinel-core`'s
    `entity_type_of_observable` and `OBSERVABLE_TYPES` (ADR 0012 §4 and §5, built in plan 0006 step
    C2). `sentinel-fingerprint` keeps no entity-type table of its own, and is one of ADR 0012 §5's
    readers.
- Each step may bind **join variables**: `join: { "<name>": "<field path>" }`.
  - Every step that binds a name must agree on its value: `equals_ci` for strings, equality for
    integers.
  - A name bound by only one step is a load error.
  - A step whose join field is absent or empty cannot fill that step. This is counted, never silent.
- Multi-key is "one partition plus joins", never a composite partition. Some steps have no user or
  session (a Windows 7045 service install has neither), so a composite key would drop them.
- The reference sequence is partitioned by host. It joins steps 0 and 1 on the logon session: 4624
  `TargetLogonId` = 5140 `SubjectLogonId`.
  - The mapping change that puts these in OCSF fields is plan 0006's, in step C3 or a follow-up:
    4624 and 4634 `TargetLogonId` → `session.uid`; 5140 `SubjectLogonId` → `actor.session.uid`.
  - Plan 0007 P3 depends on it.
- A rule path into `unmapped` is `unmapped.<one escaped flat key>`. The key uses plan 0006
  decision 9's escaping (`~` → `~0`, then `.` → `~1`), and the path is looked up once as a flat
  key. The gate rejects a path that cannot be one escaped key.

### 3. Atomic rules: `observable_types`, indicator filters, techniques from the rule
- `atomic.indicator_types` is renamed `observable_types`. The name `indicator_types` is not used
  anywhere in the rule format.
- The STIX cyber-observable type of an indicator maps to an entity type through a pinned table:

  | STIX type | Entity type |
  |---|---|
  | `ipv4-addr`, `ipv6-addr` | `ip` |
  | `domain-name` | `domain` |
  | `url` | `url` |

  Values compare after `normalise_key`. `cloud_resource` is the exception: its values compare
  lower-cased, because the mapping lower-cases the key and `normalise_key` does not (ADR 0012 §2).
- Optional rule filters: `min_confidence` (0..=100) and `kill_chain_phases` (the indicator must
  share at least one phase). An indicator with no kill-chain phases matches no phase-filtered rule.
  This is a stated limitation, and it is counted.
- Always enforced by the matcher, never optional:
  - validity by **event time**: `valid_from` ≤ time < `valid_until`;
  - the indicator's `origin:` label equals the event's origin. An indicator with no `origin:` label
    never matches, and is counted. The intel feedback job stamps origin on import;
  - indicators that are revoked, or whose STIX `indicator_types` include `benign`, never match.
    - `revoked` is added to `stix.Indicator` by a `/contract-change` before P2 merges.
    - Until it lands, only an absent value or JSON `false` counts as not revoked. Anything else
      excludes the indicator, and the exclusion is counted.
- In v1 a finding's techniques come only from the reviewed rule.
  - Indicator ATT&CK references are not copied into the chain. The runtime cannot check that an ID
    exists or which tactic it has, and intel can be wrong or poisoned.
  - The fix for "every IP is T1071.001" is scoping: `fp-c2-indicator-ip` matches only indicators in
    the `command-and-control` phase.

### 4. The lock hash covers logic, not documentation
- The hash is SHA-256 over the canonical JSON of the rule **without** its top-level `title`,
  `description`, `references` and `notes`.
  - Everything else is hashed, so a new field counts as logic unless this list grows.
  - Editing a documentation field needs review but no version bump.
- The lock names its hash scheme on a header line (`hash-scheme 2`; absent means scheme 1, the P0
  whole-document hash).
  - On a scheme change, the gate first checks every rule against the lock under the lock's own
    scheme. It then rewrites the hashes under the new scheme without version bumps.
  - So a future scope change is not reported as a logic change.
  - This first change is not migrated that way. P0b bumps every rule once, from 2 to 3, because it
    also changes logic.
  - The bump rides with a real change to every rule under the scheme-1 hash, so the gate's check
    against the develop lock (scheme 1) sees a hash change for every bumped version. Every rule gains
    `notes` (§5), and the sequence's `attack` entries also gain `step` (§1). No rule is bumped
    without a change.
- Canonical JSON:
  - UTF-8 with no BOM, no insignificant whitespace, and separators `,` and `:`;
  - object keys sorted by Unicode code point. Rust sorts explicitly rather than relying on
    `serde_json::Map` order, because the `preserve_order` feature can be unified in from any crate;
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
- In P2, the catalogue entries that have JSON rules leave the catalogue, the Rust enum and the Python
  enum.
  - The catalogue schema (`known-threats.v1.schema.json`) does not change: seven entries still
    satisfy it, and its version stays 1.
  - The catalogue's `$comment` gains a changelog line naming the five IDs and the reader evidence.
- `fp-pers-suspicious-service-install` becomes a JSON rule under the same ID.
- From P2, a gate keeps the catalogue and the library disjoint.
- In P10, each remaining stub becomes a JSON rule. When the catalogue is empty, it is deleted.

## Consequences
- P0 is merged, so P0b changes the merged library: the schema, the gate, the sequence rule, the
  atomic rule, the README, the lock (scheme line, every rule at version 3) and `coverage.json`.
  - The sequence `fp-lateral-admin-share-psexec` drops to `severity_floor: medium` inside the v3
    bump. Plan 0007 §4.6 shows the arithmetic.
  - Each `look_alike` entry in `coverage.json` declares `expect`: `no_match`, or `below_high` only
    for a rule whose floor is at most medium. The gate checks the declared value; the P5 harness
    judges it. The sequence's three look-alikes are `below_high` (plan 0007 §4.4, D6).
- The golden example (`scripts/synthetic/reference_scenario.py`) gains per-step
  `related_events[].attacks`, and its chain times become distinct. Expected incidents in the ground
  truth do not change.
- Plan 0007 P3 now depends on a plan 0006 mapping step, the session fields. Plan 0007 §10 says so.
- P2 depends on P2-pre, a `/contract-change` that adds `revoked` to `stix.Indicator`.
  - It is a tightening, so `udm_version` stays 2, and the schema's changelog gains an entry.
  - The existing example `schemas/udm/v2/examples/stix-indicator.json` gains `"revoked": false`, so
    the contract test's example list does not change.
- Sequence state is keyed by join values under each partition entity.
  - The P3 caps hold completion only while chaff on one partition key stays at or below the cap.
  - Past the cap, eviction is counted, and a triage reason is added.
- Deferred: techniques derived from indicators (plan 0007 open question 18), and a per-step maximum
  gap for steps without join variables (open question 19).
