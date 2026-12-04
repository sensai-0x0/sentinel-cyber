# ADR 0010: Normalising what the source does not say

- Status: Proposed
- Date: 2026-12-04
- Context docs: ADR 0006 (canonical model), `plans/0006-source-normalisation-layer.md` (amendment of
  2026-12-04, decisions 2 and 3), `data-model/v1/README.md` ("Invariants", "Open questions")
- Amends ADR 0006 §2 ("The Sentinel profile adds only constraints"): this ADR names the places
  where the profile is looser than OCSF 1.10.0, and the rule that decides them. Nothing here is
  built yet.

## Context
OCSF 1.10.0 marks some attributes `required` that a source does not always supply. Plan 0006 step C
meets two cases. Both were checked against the pinned definitions in `.cache/ocsf/1.10.0`:

- **Windows Service Activity (201004).** The class extends `system`
  (`extensions/windows/events/windows_service_activity.json`), and `events/system/system.json` marks
  `actor` and `device` `required`. Event 7045 names the service, its image path, its type, its start
  type and its run-as account (`AccountName`). It names no actor. The account that installed the
  service is not in `event_data`.
- **API Activity (6003), Datastore Activity (6005), File Hosting Activity (6006).** Each class marks
  `src_endpoint` `required` (`events/application/api_activity.json`, `datastore_activity.json`,
  `file_hosting.json`). `objects/network_endpoint.json` adds a constraint: `at_least_one` of `ip`,
  `mac`, `uid`, `name`, `hostname`, `svc_name`, `instance_uid`, `interface_uid`, `interface_name`,
  `domain`. The four sources behind these classes carry only an IP address for the source:
  - Azure `callerIpAddress` and Microsoft 365 `ClientIP` may be absent;
  - pgaudit `remote_host` may be a host name or `[local]`;
  - any of them may be invalid.
- `objects/actor.json` has its own `at_least_one` constraint (`process`, `user`, `iam_role`,
  `invoked_by`, `session`, `application`, `app_name`, `app_uid`).

Three rules already stand, and they conflict with OCSF's requirement here:

- Invariant 1: never silently drop a Critical.
- Invariant 3: nothing left behind.
- The data-model rule: a well-formed record of a known kind is never dead-lettered because a value
  is odd. The odd value goes to `unmapped`, and the event goes on.

The canonical schema already differs from OCSF on system classes:
- `ocsf.WindowsServiceActivity` requires `win_service` and `device`, not `actor`;
- `ocsf.FileActivity` requires only `file`.

`ocsf.ApiActivity`, `ocsf.DatastoreActivity` and `ocsf.FileHostingActivity` require `src_endpoint`.
`ocsf.NetworkEndpoint` has no required property, so `{}` is valid against `schemas/udm/v2`.

## Decision

### 1. Never invent
A normaliser writes only what the source vouches for. It never fills a gap with a guess, a
placeholder or a constant that reads like data. In particular, none of these:
- `0.0.0.0` or `unknown` as an address or host name;
- the event provider (`Service Control Manager`) as the actor;
- the run-as account (`AccountName`) as the actor;
- a NetBIOS workstation name as a host entity.

### 2. A required attribute the source does not supply
- **The canonical schema does not require it:** the attribute is omitted. A 7045 event has no
  `actor`.
- **The canonical schema requires the object:** the object is emitted with only what the source
  vouches for, which may be nothing.
  - A 6003, 6005 or 6006 event whose source address is absent, `null`, empty or invalid has
    `src_endpoint: {}`.
  - An invalid value is kept in `unmapped` under its source path, as the README's unmapped rule
    says.
  - No observable and no entity come from it.
- **Never an empty `actor`.** `actor.json`'s `at_least_one` constraint is respected. Every mapping
  that emits an actor sets at least one of its members from a required source field.

### 3. The record stays an event
A missing or unusable value in an OCSF-required attribute is not a reason to dead-letter. The
record keeps its class, its activity and every other attribute. Dead-lettering would drop the event,
which a Critical chain might need (invariant 1).

### 4. Every looser spot is named and tested
The Sentinel profile of OCSF 1.10.0 is looser than OCSF in exactly these places. Each one is
listed in `data-model/v1/README.md`.

| Class | OCSF says | Sentinel profile | When |
|---|---|---|---|
| Windows Service Activity (201004) | `actor` required (`system`) | `actor` omitted | The source names no actor (Windows 7045 today) |
| API Activity (6003), Datastore Activity (6005), File Hosting Activity (6006) | `src_endpoint` required, with at least one of its identifying attributes (`network_endpoint` `at_least_one`) | `src_endpoint` present; it may be `{}` | The source address is absent, `null`, empty or invalid |

The step C vector test (plan 0006, step C4) asserts both directions:
- an empty `src_endpoint` appears only when the source address field is absent, `null`, empty or
  invalid;
- a 201004 event has no `actor` only when the record names none.

A new looser spot needs an amendment to this ADR.

## Alternatives rejected
- **Dead-letter the record.** This loses the event, which may belong to a Critical chain
  (invariant 1). It also breaks the data-model rule.
- **Invent a value.** A placeholder address or host merges every unknown source into one entity.
  Correlation would then join unrelated incidents. A misattributed actor (the provider, the run-as
  account) misleads analysts and fingerprints.
- **Make `src_endpoint` optional in the canonical schema.** This removes a requirement. The Rust
  mirror changes type (`NetworkEndpoint` to `Option<NetworkEndpoint>`), and under the wire-contract
  rule that change needs a new `udm_version`. The gain over `{}` is only cosmetic.

## Consequences
- An OCSF validator that enforces `required` and `at_least_one` flags those events.
  `scripts/check_ocsf_profile.py` does not check constraints today. If it gains that check, the
  table in §4 is its allow-list.
- Fingerprints and analysts must read a missing actor or an empty source endpoint as **unknown**,
  never as benign or internal.
- No schema or mirror change is needed. Both mirrors and the schema already accept `src_endpoint:
  {}` and a 201004 event without `actor`.
- The STIX mapping in the connector creates no IP observable from an empty endpoint, because there
  is no address in it.
- If a source later supplies the missing data, the mapping adds it. One example is the account
  that installed a service: plan 0006 open question A2 asks whether Winlogbeat's record of the
  event's security user is mapped. The looser spot then narrows; it never widens without an
  amendment here.
