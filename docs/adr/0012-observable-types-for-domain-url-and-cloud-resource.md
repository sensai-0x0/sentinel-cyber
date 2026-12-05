# ADR 0012: Observable types for domain, URL and cloud-resource entities

- Status: Proposed
- Date: 2026-12-04 (revised the same day after `contract-guardian`'s review: §3 to §5)
- Context docs: ADR 0006 (canonical model: "`observables` are mandatory for every entity the event
  involves"), `plans/0006-source-normalisation-layer.md` (amendment of 2026-12-04, decision 4),
  `docs/developer/data-model.md` §8 (integrity table; it was in plan 0002, now archived),
  `docs/developer/data-model.md` §4.8 and §8, `.agents/rules/wire-contract.md` (the tightening rule),
  `crates/sentinel-core/src/udm/entity.rs`
- This adds to ADR 0006 and narrows the integrity rule `event_entity_unresolved`. Nothing here is
  built yet.

## Context
An OCSF observable resolves to a Sentinel entity when the observable's `type_id` equals the
entity's `observable_type_id` and its `value` equals the entity's key (`docs/developer/data-model.md`
§4.8; integrity rule `event_entity_unresolved`). Three checkers implement this, all on the pair
(`type_id`, key):
- `crates/sentinel-core/src/udm/integrity.rs` `event_entities` (lines 414-438);
- `packages/sentinel-udm/src/sentinel_udm/integrity.py` `_event_entities` (lines 259-273);
- `crates/sentinel-eval/src/validate.rs` `event_references` (lines 537-574), the harness.

`EntityType::observable_type` fixes the observable type of each entity type. Today it has none for
`domain`, `url` and `cloud_resource`. The data-model v1 mappings need all three:

- Sysmon 22 `query.hostname` and web-proxy `http_request.url.hostname` → `domain`;
- web-proxy `http_request.url.url_string` and Microsoft 365 `file.uri` → `url`;
- Azure Activity `resources[0].uid` → `cloud_resource`.

ADR 0006 makes observables mandatory for every entity an event involves. Step C cannot emit these
events correctly without an observable type, so the decision cannot wait.

What OCSF 1.10.0 says (read from the pinned `.cache/ocsf/1.10.0`):
- `dictionary.json` `types`:
  - `hostname_t` is observable 1 "Hostname";
  - `url_t` is 6 "URL String";
  - `resource_uid_t` is 10 "Resource UID".
- `objects/dns_query.json` `hostname` and `objects/url.json` `hostname` are dictionary `hostname`,
  of type `hostname_t`.
- `objects/url.json` `url_string` and `objects/file.json` `uri` are of type `url_t`.
- `objects/_resource.json` `uid` (inherited by `resource_details`) is of type `resource_uid_t`.
- OCSF 1.10.0 has no observable type for a domain name as distinct from a host name. Every
  `observable` number in `dictionary.json`, `objects/` and the Windows extension was checked.

The step A examples already use these type IDs (`schemas/udm/v2/examples/event-dns.json`,
`event-http.json`, `event-api-activity.json`). That is true for the IDs only. They do not use the
mappings' observable names:
- `event-http.json` names the URL observable `http_request.url`;
- `event-api-activity.json` names the resource observable `resources.uid`;
- `event-file-hosting.json` puts the URL in `file.path` and has no `url` observable.

## Decision

### 1. The types
| Entity | Observable `type_id` | Because the attribute it points at is |
|---|---|---|
| `domain` | 1 Hostname | `hostname_t` (`query.hostname`, `url.hostname`) |
| `url` | 6 URL String | `url_t` (`url.url_string`, `file.uri`) |
| `cloud_resource` | 10 Resource UID | `resource_uid_t` (`resource_details.uid`) |

`email_address` and `registry_key` stay without a type until a mapping needs them.

### 2. The value is the normalised key
An observable's `value` is `normalise_key(entity type, key)` (`sentinel_core::udm::ids`,
`sentinel_udm.ids`). That is the entity key itself, so resolution holds by construction. This
applies to every entity type, not only the new ones.

When the normalised key is empty, the normaliser emits no observable.

`normalise_key` only trims a `cloud_resource` key; it does not lower-case it
(`crates/sentinel-core/src/udm/ids.rs` lines 47-51). The Azure mapping lower-cases it instead
(`azure-activity.yaml`: `key: lower(resourceId)`). So the entity key, the observable value and the
entity ID are lower-case. `stix_indicator_id(cloud_resource, value)` uses `normalise_key`, so it
does not lower-case either. An indicator built from the source's mixed-case `resourceId` would get a
different ID from one built from the entity key. A producer of a `cloud_resource` indicator builds
it from the entity key.

### 3. The observable `name`
`name` is the attribute path the observable describes. The mappings are authoritative: a
normaliser writes each mapping entity entry's `observable` field verbatim as `name`. Checked against
every entity entry in the nine files under `data-model/v1/mappings/`, the grammar is:
- a dotted path of OCSF attribute names from the event root;
- it ends at the attribute that holds the value (`src_endpoint.ip`, `query.hostname`,
  `http_request.url.url_string`, `file.uri`, `win_service.name`), or at the object the entity
  stands for (`user`, `actor.user`, `process`, `actor.process`, `process.file.hashes`);
- an array index appears only when the mapping fixes one element: `resources[0].uid` (an Azure
  record has one resource). When every element yields an observable, the array has no index
  (`answers.rdata`, `process.file.hashes`).

Every name the mappings use:

| `type_id` | Names | Entity type |
|---|---|---|
| 1 | `device.hostname`, `dst_endpoint.hostname` | `host` |
| 1 | `query.hostname`, `http_request.url.hostname` | `domain` |
| 2 | `src_endpoint.ip`, `dst_endpoint.ip`, `answers.rdata` | `ip` |
| 4 | `user`, `actor.user` | `user` |
| 6 | `http_request.url.url_string`, `file.uri` | `url` |
| 8 | `process.file.hashes` | `file` |
| 10 | `win_service.name` | `service` |
| 10 | `resources[0].uid` | `cloud_resource` |
| 25 | `process`, `actor.process` | `process` |

The examples and their generator change to these names (plan 0006 step C2).

### 4. Entity type comes from (`name`, `type_id`), and resolution uses it
The table in §1 is not one-to-one:
- `host` and `domain` both use 1;
- `service` and `cloud_resource` both use 10.

With resolution on (`type_id`, key) alone, a DNS event whose `query.hostname` observable has only a
`host` entity with the same key passes, though its `domain` entity was dropped. That breaks
invariant 3 (nothing left behind). So:

**Derivation.** The entity type of an observable comes from (`name`, `type_id`) through the table
file (§5):
1. Take the entity types whose observable type is `type_id`.
2. If there is exactly one, that is the entity type. `name` is not read.
3. If there are several, it is the one whose `names` list contains `name`.
4. Otherwise the observable has no entity type.

**Resolution.** An event observable resolves when the bundle carries an entity with:
- `type` equal to the derived entity type;
- `observable_type_id` equal to the observable's `type_id`;
- `key` equal to the observable's `value`.

An observable with no derived entity type resolves to nothing. Keeping `observable_type_id` in the
match makes this a strict tightening: every observable that resolves under the new rule also
resolved under the old one. The existing mutation tests, `test_entity_must_match_observable_type`
(`packages/sentinel-udm/tests/test_integrity.py`) and its Rust twin in
`crates/sentinel-core/src/udm/integrity.rs` (`observable_type_id = 20`), keep passing unchanged.

**The violation code stays `event_entity_unresolved`, narrowed.** It is not a new code, because:
- the rule and its meaning are the same: an event observable must resolve to a carried entity.
  Only the definition of "resolves" is more exact;
- the object (the event ID) and the fail-open handling (forward at rule severity, one triage reason
  naming the code) do not change;
- a new code would split one failure into two codes for one cause. Every reader of the codes
  (both enums, the plan 0002 table, `docs/developer/data-model.md` §8, triage reasons) would have to
  learn it, and gain nothing.

The detail text stays as it is: the observable's position and `type_id`, never its `value` or
`name`. A bundle on the bus is untrusted input, so `name` is treated like content.

**Contract.** This is a tightening under the wire-contract rule, so `udm_version` stays "2". Both
conditions hold:
- **Every in-repository producer already satisfies it.** No committed bundle, scenario, example or
  fixture carries a `domain`, `url` or `cloud_resource` entity. In every committed bundle
  (`schemas/udm/v2/examples/incident-bundle.json`, `incident-message.json`, the reference scenario
  `ws-to-dc-credential-theft`), the only type 1 observable name is `device.hostname` and the only
  type 10 name is `win_service.name`. No producer emits those entity types yet:
  `sentinel-normalise`, `scripts/synthetic/reference_scenario.py`, `class_examples.py`.
- **No consumer outside this repository reads v2.**

The `udm.schema.json` `$comment` changelog records it (plan 0006 step C2b).

**Rollout.** Consumers first, in one commit: `sentinel-core` integrity and `sentinel-eval` (the
harness), then `sentinel_udm` integrity (the analysis agents and the connector). Then producers.
No normaliser emits a type 1 `domain` or a type 10 `cloud_resource` observable before that commit
has merged (plan 0006, "Rollout").

### 5. One table and its readers
The table is a contract artefact, `schemas/udm/v2/entity-observable-types.json`, beside the schema.
For each entity type it gives the observable `type_id` and its caption. For a `type_id` that more
than one entity type shares, each of those entity types also lists its `names` (the §3 table). The
`names` lists of entity types that share a `type_id` are disjoint. Entity types without a type
(`email_address`, `registry_key`) are absent.

Its readers:
- `EntityType::observable_type` and the derivation function in `sentinel-core`, used by both
  `sentinel-core` integrity and `sentinel-eval`;
- the matching table and derivation function in `sentinel_udm`;
- `scripts/data_model/check_mappings.py`. It also checks that every mapping entity entry's
  (`observable`, `type_id`) derives that entry's `entity`;
- `scripts/synthetic/reference_scenario.py` and `scripts/synthetic/class_examples.py`. Their own
  copies go (`OBSERVABLE`, and its inverse `OBS_KIND`, which cannot hold a shared `type_id`);
- the plan 0006 Python reference (`scripts/data_model/reference/`);
- `sentinel-fingerprint` (plan 0007 P2 and P3, ADR 0013 §2): it checks each sequence step's `key` at load and resolves it at runtime through `entity_type_of_observable`, and keeps no table of its own.

Each mirror's tests compare its table with the file, and a test that edits one side fails. The
change goes through `/contract-change` (plan 0006 steps C2 and C2b), reviewed by
`contract-guardian`.

**The table is descriptive for `Entity.observable_type_id`.** Neither the schema nor any integrity
rule checks an entity's `observable_type_id` against its row on its own. An entity that disagrees
with its row simply cannot be resolved by any observable. Enforcing the table on entities, or
changing a row, falls under the tightening rule (or needs a new `udm_version` if it fails it).

## Alternatives rejected
- **Defer: emit no observable for these entities.** This contradicts ADR 0006. A DNS or proxy
  incident would carry no domain or URL entity. Atomic intel matching on domains and URLs would then
  have nothing to resolve against.
- **A distinct non-OCSF type (99 Other) per entity type**, to keep the table one-to-one. This drops
  the standard meaning that OCSF consumers rely on, to save a lookup Sentinel can do on the
  attribute path.
- **The object observable types** (23 URL, 21 User; `objects/url.json`, `user.json`) for the new
  entity types. The attributes they point at are strings (`url_string`, `uri`, `hostname`, `uid`),
  whose types are the `*_t` types in §1. Sentinel is not consistent here already: `process` uses 25
  Process (an object type), and the user observable `actor.user` is an object path typed 4 User
  Name. Those rows stand; this ADR does not change them.
- **Keep resolution on (`type_id`, key).** It lets a `host` entity stand in for a dropped `domain`
  entity (§4).
- **A new violation code for the narrowed rule** (§4).

## Consequences
- `normalise_key` lower-cases URL keys. Two URLs that differ only in path case therefore become one
  `url` entity. `http_request.url.url_string` and `file.uri` keep the exact text. This is today's
  rule in both mirrors. Changing it would be a separate decision, because it also changes STIX
  indicator IDs. The connector takes an indicator's pattern value from `url_string` (or `file.uri`),
  not from the lower-cased key, so the indicator matches the URL as it was requested.
- A DNS query for a host Sentinel already knows yields a `domain` entity and a `host` entity with
  the same key. They stay two entities, and each must be carried. Whether correlation should link
  them is a plan 0007 question.
- The host key lower-cases and now also trims, through `normalise_key`. This changes no committed
  output: no committed host name has surrounding whitespace.
- The array grammar is irregular: `process.file.hashes` stops at the array, `answers.rdata` goes
  into its elements, and only `resources[0].uid` carries an index. The two names without an index
  have `type_id`s that one entity type owns (8 and 2), so §4 never reads them. Making the grammar
  regular is a mapping change, and it would change the reference scenario's committed output
  (`process.file.hashes`). It is not done here (plan 0006 open question A7).
