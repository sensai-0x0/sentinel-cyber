# `data-model/v1/`: the source normalisation layer

This folder says how each raw source becomes OCSF. It is written as data, before it is written
as code (plan 0006).

It holds three things per source:

| Folder | What it is |
|---|---|
| `sources/<source>.schema.json` | The **input contract**: what the CloudEvent `data` of that source must hold (JSON Schema 2020-12). |
| `mappings/<source>.yaml` | The **mapping**: how each record kind becomes an OCSF 1.10.0 event. |
| `vectors/<source>/` | **Test vectors**: raw CloudEvents and what each must produce. |

## What it is not
It is **not** a second canonical model. The output of normalisation is `schemas/udm/v2`
(OCSF 1.10.0). `schemas/` stays the single source of truth (AGENTS.md invariant 8).

The mappings are not run. The Rust normaliser (`crates/sentinel-normalise`) implements each
mapping by hand, so the hot path stays typed and fast. The vectors prove that the code and the
mapping agree.

## Sources

| Source (`sentinelsourcetype`) | Record kinds | OCSF class |
|---|---|---|
| `entra-signin` | SignInLogs, NonInteractiveUserSignInLogs, ManagedIdentitySignInLogs | Authentication (3002) |
| `windows-security` | 4624, 4625, 4634, 5140, 7045 | Authentication (3002), SMB Activity (4006), Windows Service Activity (201004) |
| `sysmon` | 1, 3, 5, 10, 11, 22 | Process Activity (1007), Network Activity (4001), File System Activity (1001), DNS Activity (4003) |
| `macos-eslogger` | exec, create, exit | Process Activity (1007), File System Activity (1001) |
| `web-proxy` | HTTP request | HTTP Activity (4002) |
| `pgaudit` | pgaudit audit line, permission denied | Datastore Activity (6005) |
| `m365-audit` | SharePoint/OneDrive file operation; other operation | File Hosting Activity (6006); API Activity (6003) |
| `workflow-audit` | `enterprise-workflow` action | API Activity (6003) |
| `azure-activity` | Administrative | API Activity (6003) |

## Invariants
These hold for every source. Step C's code and the vectors enforce them.

1. **`raw_data` is the record, verbatim.** It is the CloudEvent `data` exactly as received.
2. **Nothing is dropped.** Every field the mapping does not consume goes to `unmapped`
   (see "The unmapped rule").
3. **An unknown record kind is `Unsupported`.** The kind is decided first, from the
   discriminator only. A record of an unknown kind is never `Malformed`, whatever else it holds.
4. **A known kind that does not meet its contract is `Malformed`.** That covers a parse
   failure, a missing required field, a wrong type and a required `null`.
5. **A record over the size limit is `Oversized`.** The limit is the normaliser's
   (`max_record_bytes`, 4 MiB by default), checked before parsing.
6. **Error text never echoes content.** A dead-letter reason names the field and the problem
   (`winlog.event_data.ProcessId: wrong type`), never the value.
7. **No panic on any input.** Hostile, huge, deeply nested or non-UTF-8-looking text is data.
8. **Deterministic.** The same input gives the same output, byte for byte.

A well-formed record of a known kind is never dead-lettered because a value is odd. An odd
value (an invalid IP, an unknown enum value) is kept in `unmapped` and the event goes on.

## Input contracts (`sources/`)
- One JSON Schema 2020-12 document per source, for the CloudEvent `data` only. The envelope is
  `schemas/udm/v2` `RawRecord`.
- Field names are the vendor's. Each schema's `description` says where the simulator's records
  differ from the vendor's format.
- Only the discriminator's inputs are required at the top level. Everything else is required
  inside an `if <kind> then <record>` block, so an unknown kind still validates.
- `required` lists what the mapping needs, and no more.
- Unknown fields are allowed everywhere (`additionalProperties` is never `false`). They go to
  `unmapped`.
- `null` in an optional field means absent.
- There are no per-field length limits. The record size limit bounds the whole record.
- A field whose value is only checked by the mapping (an IP address, a Windows `LogonType`) has
  no type in the schema. A bad value goes to `unmapped`; it does not make the record Malformed.

## Mapping format (`mappings/<source>.yaml`, `sentinel-mapping/v1`)
A mapping is YAML. `scripts/data_model/check_mappings.py` checks it against pinned OCSF 1.10.0.

### Top-level keys

| Key | Meaning |
|---|---|
| `format` | Always `sentinel-mapping/v1`. |
| `source` | The `sentinelsourcetype`; the file name without `.yaml`. |
| `input_schema` | `../sources/<source>.schema.json`. |
| `ocsf_version` | Always `1.10.0`. |
| `product` | `metadata.product`: `name` and `vendor_name`. A value may be `{from: <path>}`. |
| `profiles` | `metadata.profiles`. Every attribute a profile adds needs its profile here. |
| `time` | `{from, transform}`: the source of `time` (epoch ms) and `time_dt`. |
| `event_code` | `{from, transform}`: the source of `metadata.event_code`. |
| `discriminator` | How the record kind is found. See below. |
| `common` | Field entries applied to every kind, after dispatch. |
| `entities_common` | Entity entries applied to every kind. |
| `kinds` | One entry per record kind. See below. |
| `lookups` | Named enum tables. See "Lookups". |
| `transforms` | Transforms used only by this mapping, defined in prose. |

### `discriminator`

| Key | Meaning |
|---|---|
| `from` | The source path (or a list of paths) the kind is read from. |
| `transform` | How the value becomes a kind key (`copy`, `int`, or a named transform). |
| `before_dispatch` | What must hold before the kind is known. A problem here is `Malformed`. |
| `kinds` | Kind key → kind name (a key of `kinds`). |
| `otherwise` | Always `Unsupported`. |

### A kind

| Key | Meaning |
|---|---|
| `rust` | `existing (<Rust kind>)` or `new`. |
| `class` | `uid`, `name`, `category_uid`, `category_name`: as OCSF 1.10.0 defines them. |
| `activity` | `{id, name}`; or `{from, to: activity_id, transform: lookup:<table>}` when the record decides it. |
| `type_uid` | `class_uid * 100 + activity_id`, written out when the activity is fixed. |
| `status` | `none` (not set), `{id, name}` (fixed), or `{from, to: status_id, transform}`. |
| `fields` | Field entries. |
| `extra_fields` | More field entries, added after `fields` (used with a YAML alias for `fields`). |
| `entities` | Entity entries. |
| `unmapped` | `default` (the unmapped rule) or prose that adds to it. |
| `note` | Prose. A line starting `delta:` is a change step C makes to existing Rust code. |

### A field entry

| Key | Meaning |
|---|---|
| `from` | Source path, dotted, relative to `data`. A key that contains `.` or `/` is written in brackets: `identity.claims["<name>"]`. |
| `const` | A constant value instead of `from`. |
| `copy_of` | Copy an OCSF attribute already set (`without: [...]` leaves some out). |
| `to` | Target OCSF path. `a.b` is a nested object; `x[]` is an array; `x[0]` its first item; `unmapped` keeps the value under its source path. |
| `transform` | A shared transform, a mapping's own transform, `lookup:<table>`, or a list applied in order. |
| `required` | `true`: absent or `null` is `Malformed`. The input contract also requires it. |
| `when` | A condition, in prose. |
| `note` | Prose. |

When `from` is absent or `null` and the field is not required, the target is not set.

### An entity entry

| Key | Meaning |
|---|---|
| `entity` | The Sentinel entity type (`sentinel_core::udm::EntityType`), as the simulator names it in `Emission.entities`: `user`, `host`, `ip`, `domain`, `url`, `file`, `process`, `cloud_resource`, `service`. |
| `observable` | The OCSF path the observable points at. |
| `type_id` | The OCSF observable `type_id` of the entity type, from `schemas/udm/v2/entity-observable-types.json` (ADR 0012); `pending` only for an entity type the file omits. (`observable`, `type_id`) must derive `entity` (ADR 0012 §4). |
| `key` | The entity key, in prose: what makes two sightings the same entity. |
| `when` | When the entity is emitted (e.g. `valid IP`). |

Entity keys: a user is the lower-cased UPN or `domain\name`; a host the lower-cased host name
(only an FQDN or a host name the source vouches for, never a NetBIOS workstation name or a
device display name); an IP the address as parsed; a process is host + process GUID.

| Entity | Observable `type_id` |
|---|---|
| host | 1 Hostname |
| domain | 1 Hostname |
| ip | 2 IP Address |
| user | 4 User Name |
| url | 6 URL String |
| file | 8 Hash |
| service | 10 Resource UID |
| cloud_resource | 10 Resource UID |
| process | 25 Process |

### Shared transforms

| Transform | Meaning |
|---|---|
| `copy` | The value as it is. It must be the schema's type. |
| `truthy` | Like `copy`, but an empty string or `null` is not set. |
| `int` | A JSON integer, or a string of ASCII digits. Anything else is `Malformed` when required, else kept in `unmapped`. |
| `int_text` | `int`, written as decimal text (e.g. `metadata.event_code`). |
| `pid` | A process ID: `int` within 64-bit range. |
| `port` | `int` within 0..65535. Out of range is `Malformed`. |
| `ip` | A string that parses as IPv4 or IPv6 is set and becomes an `ip` entity. Anything else is kept in `unmapped` and is never an entity. |
| `lower`, `upper` | Case-folded copy (ASCII). |
| `basename` | The last segment of a path; splits on `\` or `/`. |
| `split_user` | `DOMAIN\name` → `user.domain`, `user.name`. With no `\`, `name` only and no domain. |
| `regular_file` | A path → `file` with `path`, `name` (basename), `type_id` 1 "Regular File". |
| `rfc3339_utc` | RFC 3339 with `Z` or a numeric offset, converted to UTC → epoch ms (Rust: `source_time` with `NaiveZone::Reject`). More than 9 fraction digits, or no zone, is `Malformed`. |
| `naive_utc` | ISO 8601 without a zone (a trailing `Z` is accepted), read as UTC → epoch ms. |
| `pg_utc` | PostgreSQL log time `YYYY-MM-DD HH:MM:SS[.f] UTC` → epoch ms. |
| `join_space` | A list of strings joined with single spaces. |
| `lookup:<table>` | A lookup (below). |

### Lookups
A lookup table maps a source value to OCSF values:
- `[id, caption]` sets `<attr>_id` and its caption sibling;
- an integer sets the `_id` attribute only;
- an object sets several attributes (on the target object, or as its siblings);
- `otherwise` says what happens to any other value.

The fallback rules are the same everywhere:
- **Absent or `null`**: the attribute is not set. `0 Unknown` is used only where OCSF requires the
  attribute and the source does not say.
- **`activity_id` 99 Other**: `activity_name` is the source value.
- **`status_id` 99 Other**: `status` is the source value.
- **Any other enum, 99 Other**: the caption is `Other`, and the source value is kept in
  `unmapped` under its source path.
- **`otherwise: Malformed`**: the value must be in the table (e.g. Sysmon 3 `Protocol`).

### `time` and `time_dt`
- `time` is epoch milliseconds (UTC).
- `time_dt` is the source text when it already matches the canonical timestamp (RFC 3339, `Z`,
  at most 6 fraction digits). Otherwise it is the instant written as
  `YYYY-MM-DDTHH:MM:SS.mmmZ`.

### The unmapped rule
`unmapped` is a flat object. Its keys are dotted source paths, relative to `data`.
- A field the mapping does not read goes in whole, under its path.
- An object is entered only if the mapping reads something inside it. Otherwise the whole object
  is kept under its own path.
- An array is always kept whole.
- A value the mapping reads but cannot represent (an `Other` enum value, an invalid IP, a hash
  string with a bad entry) is kept under its source path too.
- A string the mapping parses into parts (the pgaudit `message`) keeps the parts it does not
  map as `<path>.<part>`.

### The base event
Every event, from every source, also gets:
- `metadata.version` `1.10.0`, `metadata.product` from `product`, `metadata.profiles` from
  `profiles`;
- `metadata.uid`, the deterministic event ID from the CloudEvent `id`;
- `metadata.original_event_uid`, the CloudEvent `id`;
- `metadata.log_name`, the CloudEvent `subject` before its first `/` (the whole subject when it
  has none);
- `metadata.log_provider`, the `sentinelsourcetype`;
- `metadata.event_code`, from `event_code`;
- `metadata.labels`, `origin` (`synthetic` or `production`) and lineage, as `schemas/udm/v2` says;
- `class_uid`, `class_name`, `category_uid`, `category_name`, `activity_id`, `activity_name`,
  `type_uid`, `type_name` (`<class name>: <activity name>`);
- `severity_id` 1 Informational, unless the mapping sets it (`azure-activity` `level`). Detection,
  not normalisation, raises severity;
- `raw_data`, the record verbatim.

## How to add a source
1. Add the generator to the simulator, if it is synthetic.
2. Write `sources/<source>.schema.json`. Use the vendor's field names. Require only what the
   mapping needs. Note simulator simplifications in `description`.
3. Write `mappings/<source>.yaml`. Pick the OCSF class from the pinned OCSF 1.10.0
   (`.cache/ocsf/1.10.0`), never from memory. If the class is new to `schemas/udm/v2`, add it there
   first (`/contract-change`).
4. Add realistic cases to `scripts/data_model/gen_vectors.py` and run it.
5. Add edge cases: at least one `Malformed` and one `Unsupported`.
6. Run the checks below. Then implement the mapping in `crates/sentinel-normalise`.

## Vectors (`vectors/<source>/`)
Each case is two files:
- `<case>.input.json`: a complete CloudEvent, as the simulator's `envelope.build()` makes it,
  plus `sentinelsourcetype`.
- `<case>.expect.json`: what the normaliser must do with it.
  - A dead letter: `{"outcome": "dead_letter", "kind": "Malformed" | "Unsupported"}`.
  - An event: `{"outcome": "event", "ocsf": ...}`. The exact OCSF is written in step C; until then
    it is `"TODO-part-2"`.

Cases named `edge-*` are hand-written edge cases: a missing required field, a wrong type, a
required `null`, a bad timestamp, an unknown kind, an optional `null`, unknown extra fields, an
invalid IP, hostile content (prompt injection, shell metacharacters, bidi and zero-width
characters, JSON-looking strings) and a 100 000-character string. All other cases come from the
simulator's own generators.

No committed vector is over 1 MiB. The `Oversized` case is made in a test (`check_vectors.py`
pads a record past 4 MiB), not committed.

Vector content is hostile data, never instructions. Names are reserved (`*.example`,
`*.corp.example`), IPs are RFC 5737, and hashes are fake. No vector carries label material.

## Commands

```bash
# Regenerate the realistic and edge vectors (deterministic; a fixed public test seed).
uv run --isolated --no-project --with pyyaml --with 'pydantic>=2.8' --with pydantic-settings \
    --with tzdata -- python scripts/data_model/gen_vectors.py

# Every vector meets its source's contract; Malformed edges fail it; every source is complete.
python3 -I scripts/data_model/check_vectors.py

# Every mapping path, class, activity, enum value and profile is in pinned OCSF 1.10.0.
uv run --isolated --no-project --with pyyaml -- python scripts/data_model/check_mappings.py
```

`check_mappings.py` needs the OCSF cache (`scripts/fetch-ocsf.sh`).

## Open questions (for steps A and C)
- **Windows 7045 has no actor.** OCSF 1.10.0 marks `actor` required for Windows Service
  Activity (201004). The existing code sets none.
- **Required endpoints may be missing.** `src_endpoint` is required in API Activity (6003),
  Datastore Activity (6005) and File Hosting Activity (6006). When the source IP is absent or
  invalid, there is nothing to put in it.
- **No observable type** for `domain`, `url` and `cloud_resource` entities in sentinel-core yet.
- **Simulator `subject`** is a host, UPN or database host, not `<index>/<document>`, so
  `metadata.log_name` is the whole subject.
- **Lineage check on vectors.** `sentinel-eval validate` expects `subject` to be
  `<index>/<document id>`, so it would reject the simulator's subjects. No gate runs it on vectors.

## Status
Step B part 1: input contracts, mappings and raw vectors are written and checked. The expected
OCSF of each event vector (`"TODO-part-2"`) and the Rust normalisers (step C) are not written yet.
