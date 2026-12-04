# ADR 0011: Observable types for domain, URL and cloud-resource entities

- Status: Proposed
- Date: 2026-12-04
- Context docs: ADR 0006 (canonical model: "`observables` are mandatory for every entity the event
  involves"), `plans/0006-source-normalisation-layer.md` (amendment of 2026-12-04, decision 4),
  `docs/developer/data-model.md` §4.8, `crates/sentinel-core/src/udm/entity.rs`
- This adds to ADR 0006. Nothing here is built yet.

## Context
An OCSF observable resolves to a Sentinel entity when the observable's `type_id` equals the
entity's `observable_type_id` and its `value` equals the entity's key (`docs/developer/data-model.md`
§4.8; integrity rule `event_entity_unresolved`). `EntityType::observable_type` fixes the observable
type of each entity type. Today it has none for `domain`, `url` and `cloud_resource`. The
data-model v1 mappings need all three:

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
- The step A examples already use these types (`schemas/udm/v2/examples/event-dns.json`,
  `event-http.json`, `event-api-activity.json`).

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

### 3. `type_id` alone does not name the entity type
The table is not one-to-one:
- `host` and `domain` both use 1;
- `service` and `cloud_resource` both use 10.

The rules for each part:
- **Resolution stays (`type_id`, `value`).** The integrity rule needs no change. A domain
  observable whose value equals a host entity's key resolves to both entities.
- **Entity type comes from (observable `name`, `type_id`).** `name` is the attribute path. Code that
  builds entities from observables uses this pair: the entity stage of plan 0007, and the harness.
  The pairs are exactly the mappings' entity entries.

### 4. One table, three readers
The entity-type → observable-type table is a contract artefact:
- `schemas/udm/v2/entity-observable-types.json`, beside the schema;
- `EntityType::observable_type` in Rust;
- a matching table in `sentinel_udm`;
- `scripts/data_model/check_mappings.py`, which reads the file instead of keeping its own copy.

Each mirror's tests compare its table with the file. The change goes through `/contract-change`, in
one commit, reviewed by `contract-guardian` (plan 0006 step C2). It is additive: no `udm_version`
change.

## Alternatives rejected
- **Defer: emit no observable for these entities.** This contradicts ADR 0006. A DNS or proxy
  incident would carry no domain or URL entity. Atomic intel matching on domains and URLs would then
  have nothing to resolve against.
- **A distinct non-OCSF type (99 Other) per entity type**, to keep the table one-to-one. This drops
  the standard meaning that OCSF consumers rely on, to save a lookup Sentinel can do on the
  attribute path.
- **The object observable types** (23 URL, 21 User, …). The observables point at string
  attributes (`url_string`, `hostname`), whose types are the `*_t` types above.

## Consequences
- `normalise_key` lower-cases URL keys. Two URLs that differ only in path case therefore become one
  `url` entity. `http_request.url.url_string` and `file.uri` keep the exact text. This is today's
  rule in both mirrors. Changing it would be a separate decision, because it also changes STIX
  indicator IDs.
- A DNS query for a host Sentinel already knows yields a `domain` entity and a `host` entity with
  the same key. They stay two entities. Whether correlation should link them is a plan 0007
  question.
- The host key lower-cases and now also trims, through `normalise_key`. This changes no committed
  output: no committed host name has surrounding whitespace.
