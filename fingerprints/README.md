# Fingerprint library

The stage-S0 detection rules (ADR 0008), in the JSON format of plan 0007 §4.4. `detection-engineer`
writes them; `detection-auditor` decides when a detection is done.

## Pinned releases

| Standard | Release | Checked by |
|---|---|---|
| MITRE ATT&CK Enterprise | **v20.1** | `/attack-lookup`; the `fingerprints` gate (`.cache/attack/enterprise-attack-20.1.json`) |
| MITRE ATLAS | **2026.11** | `/atlas-lookup`; the `fingerprints` gate (`.cache/atlas/ATLAS-2026.11.json`) |
| OCSF | **1.10.0** (with the Windows extension) | the `fingerprints` gate, through `scripts/check_ocsf_profile.py` |

A release bump is a deliberate change: update this table, the constants at the top of
`scripts/fingerprints/check_rules.py` and the fetch scripts together, then fix every rule the gate
rejects.

## Layout

```
fingerprints/
  README.md            this file
  rule.schema.json     JSON Schema 2020-12 for one rule (closed: unknown keys are errors)
  rules/<layer>/<id>.json
  fingerprints.lock    id, version and sha256 of each rule's canonical JSON
  coverage.json        true-positive and true-negative events per rule (never read at runtime)
```

## Rule format

One rule per file at `rules/<layer>/<id>.json`. The file name is the `id`, and the first directory
is the `layer`.

| Field | Rule |
|---|---|
| `id` | `^fp-[a-z0-9]+(-[a-z0-9]+)*$`, stable forever. By convention `fp-<tactic>-<what>`. |
| `version` | Positive integer. Bump it on **any** logic change, because finding IDs include it. |
| `layer` | `atomic` \| `behavioural` \| `sequence` \| `statistical` |
| `title`, `description` | Trusted text; may reach OpenCTI. Say why this confidence, and the known false positives. |
| `attack` | At least one `{technique, tactic}`. ATT&CK (`T1003.001`, `TA0006`) or ATLAS (`AML.T0051.001`, `AML.TA0005`), never mixed in one entry. Sub-techniques where they exist. |
| `confidence` | 0..=100, base confidence |
| `severity_floor` | `informational` \| `low` \| `medium` \| `high` \| `critical` (`critical` = Critical floor, ADR 0008) |
| `references` | At least one `https://` URL |
| `match` | Behavioural only (required there): see below |
| `atomic`, `sequence`, `statistical` | Required by, and only allowed in, their own layer |
| `step_only` | `true` = feeds sequences and makes no finding alone. Absent means `false`; only a behavioural rule may set it. |

Rules must not name scenarios, and carry no labels (evals.md).

### Behavioural: `match`

```json
"match": {
  "class": "process_activity",
  "activity": ["open"],
  "all":  [ { "field": "process.file.name", "op": "equals_ci", "value": "lsass.exe" } ],
  "any":  [ ... ],
  "none": [ ... ]
}
```

- `class` is the OCSF class name (`process_activity`, `authentication`, `smb_activity`,
  `windows_service_activity`, ...).
- `activity` lists OCSF activity captions in snake case (`Open` → `open`, `Set User ID` →
  `set_user_id`). Absent means every activity of the class.
- `all`, `any` and `none` hold conditions, and at least one of them is present. All present groups
  must hold. A condition is a predicate or a nested group: an object with exactly one of `any`,
  `all` or `none`.
- A predicate is `{ "field", "op", "value" }`. `field` is an OCSF attribute path of the class, or
  `unmapped.<dotted source path>`.

| Operator | `value` | Attribute type |
|---|---|---|
| `equals` | string, integer or boolean | string, integer or boolean (the value's type must match) |
| `in` | non-empty array of strings or integers | string or integer |
| `equals_ci`, `contains_ci`, `starts_with_ci`, `ends_with_ci` | non-empty string | string (IP addresses count) |
| `in_ci` | non-empty array of strings | string |
| `regex` | `regex`-crate syntax, linear time | string |
| `exists` | none | any, including objects |
| `mask_any`, `mask_all` | positive decimal integer (`0x1010` is `4112`) | integer |
| `gt`, `lt` | integer | integer or float |
| `cidr` | one CIDR | IP address |

`_ci` means Unicode simple case folding.

Rule files are parsed strictly. A duplicate key anywhere, or any non-integer number (`50.0`,
`5e1`, `NaN`, `Infinity`), is an error. JSON Schema alone would accept `50.0` as an integer, and
would keep the last of two duplicate keys while a reviewer may read the first. Integers are
decimal.

### Atomic

```json
"atomic": { "fields": ["dst_endpoint.ip"], "indicator_types": ["ipv4-addr"] }
```

Field values are matched, after `normalise_key`, against STIX 2.1 indicators in the intel feed.
In production the feed is OpenCTI intel; in the harness it is the scenarios' `indicators.ndjson`.
`indicator_types` names the STIX cyber-observable types the indicator patterns compare.

### Sequence

```json
"sequence": {
  "key": "device.hostname",
  "window_secs": 900,
  "order": "strict",
  "steps": [ { "ref": "fp-lat-ntlm-network-logon" }, { "ref": "fp-lat-admin-share-access" } ]
}
```

`key` is the observable whose entity every step shares, and it must be an attribute of every step's
class. `window_secs` is event time from the first step to the last. `order` is `strict` or `any`.
There are at least two steps, and each names a behavioural rule, which may be `step_only`.

### Statistical

`{ "feature": <built-in feature>, "threshold": <integer> }`. Advisory only: never `critical`. The
evaluator is plan 0004 item 6. Until it exists the loader refuses this layer, so the gate refuses it
too.

## Version lock

`fingerprints.lock` has one line per rule, `id version sha256`, and one line per removed rule,
`id retired` (a tombstone). The hash is over the rule's canonical JSON: keys sorted, no
insignificant whitespace, UTF-8 without ASCII escaping.

The gate reads the **baseline** lock from git, at the merge-base of HEAD with `origin/develop`
(`--base` changes the ref). The change under review cannot edit its baseline. Against it, the
gate fails when:
- a rule's hash changed and its version did not go up;
- the version changed and the logic did not;
- a version went down;
- an id disappeared without a tombstone;
- a tombstone was removed;
- a retired id comes back. An id is never reused, whatever its version.

A branch needs one version bump per rule, however many edits it makes. While develop has no
library, there is no baseline: the gate says so, and checks against the work tree's lock alone.

After a logic change and a version bump, or after removing a rule, rewrite the lock:

```bash
uv run python scripts/fingerprints/check_rules.py --write-lock
```

It applies the same rules, writes tombstones for removed ids, refuses rather than writing a lock
the gate would reject, and never edits rules.

## Coverage

`coverage.json` links every rule to events in scenarios under `siem/incoming/synthetic/scenarios/`:

```json
{ "rules": { "<id>": {
  "true_positive": [ { "scenario": "<dir>", "events": ["evt--..."] } ],
  "true_negative": [ { "scenario": "<dir>", "events": ["evt--..."] } ],
  "gap": "what coverage is still missing"
} } }
```

Every linked event must be of the rule's own kind:
- behavioural: its class, and one of its activities where it names any;
- sequence: the class and activities of one of its steps;
- atomic: an event that carries one of its fields.

A true negative is such an event that the rule must not match. It must not be an event the
scenario expects in an attack: the `event_refs` and `raw_refs` of `expected_incidents` in the
committed `scenario.json`.

Every rule needs a true positive. A `gap` says what is still missing, and may stand beside true
negatives. It is required:
- when a rule has no true negative;
- when a `critical` rule has fewer than three benign look-alikes (evals.md).

The gate prints every rule with a gap on every run, until the scenarios exist. Only `verify.sh`
and `detection-auditor` read this file. The runtime never does.

## Rule notes

A rule's `description` may reach OpenCTI, so it says only what the rule detects. §4.4 defines no
unpublished field, so false positives, evasions and mapping notes live here instead.

| Rule | Floor | Notes |
|---|---|---|
| `fp-exec-powershell-encoded-command` | medium | **False positives:** management agents and installers that ship encoded commands. **Evasion:** a renamed PowerShell host (the rule checks the file name); a command passed through an environment variable or stdin. |
| `fp-cred-lsass-memory-access` | high | **False positives:** processes that open LSASS in normal operation (csrss.exe, wininit.exe, MsMpEng.exe, EDR agents) where their mask holds PROCESS_VM_READ; query-only opens (0x1000) do not match. No allow-list yet: an allow-list by file name is trivially evaded. |
| `fp-cred-lsass-dump-command` | high | **Evasion:** naming the target by process ID instead of name; `fp-cred-lsass-memory-access` still sees the memory read. The same tool dumping any other process does not match. |
| `fp-c2-indicator-ip` | high | **Mapping:** T1071.001 because the feed's C2 indicators are HTTP(S) endpoints; an indicator of another kind still matches, so the indicator's own references are the better technique evidence. **False positives:** stale indicators, and shared CDN addresses an indicator once named. A firewall-denied attempt still matches. |
| `fp-lat-ntlm-network-logon` | low, step only | Pass the hash produces exactly this, but so does much legitimate NTLM, so it only feeds sequences. |
| `fp-lat-admin-share-access` | medium | **False positives:** software deployment and backup tools that copy over admin shares. IPC$ and named shares do not match. |
| `fp-exec-windows-service-install` | informational, step only | Matches every install, whatever the name or image path, so renamed remote-execution services (PsExec `-r`, smbexec-like tools) are not missed. The sequences that use it supply the precision. |
| `fp-lateral-admin-share-psexec` | high | **False positives:** an admin using PsExec legitimately; software deployment that pushes an installer service over NTLM (SCCM client push, PDQ Deploy). **Limit:** the key is the host, so unrelated logon, share and service events by different users on one host inside the window also chain. The floor is High, not Critical: a Critical needs the plan 0007 §4.6 raises (asset criticality such as a tier0 target, tactic progression, intel corroboration), not this chain alone. |

## The gate

`scripts/verify.sh data` runs the `fingerprints` gate (`scripts/fingerprints/check_rules.py`):

- the schema;
- file name and directory;
- unique IDs;
- sequence references;
- ATT&CK and ATLAS existence and tactic fit;
- OCSF classes, activities, paths and operator types;
- the lock;
- coverage.

The `sentinel-fingerprint` loader (plan 0007 P2) checks the same rules again at start-up, and
refuses to start on any invalid rule.

## Authoring

Use `/new-fingerprint`. Map with `/attack-lookup` (and `/atlas-lookup` for AI-related behaviour),
never from memory. Write the scenario before the rule. Run `scripts/verify.sh data`, then hand the
rule to `detection-auditor`.
