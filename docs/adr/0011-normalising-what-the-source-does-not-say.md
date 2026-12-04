# ADR 0011: Normalising what the source does not say

- Status: Proposed
- Date: 2026-12-04 (revised the same day after `contract-guardian`'s review: §2 and §4)
- Context docs: ADR 0006 (canonical model), `plans/0006-source-normalisation-layer.md` (amendment of
  2026-12-04, decisions 2 and 3), `data-model/v1/README.md` ("Invariants", "Open questions")
- Amends ADR 0006 §2 ("The Sentinel profile adds only constraints"): this ADR names the places
  where the profile is looser than OCSF 1.10.0, and the rule that decides them. Nothing here is
  built yet.

## Context
OCSF 1.10.0 marks some attributes `required` that a source does not always supply. Plan 0006 step C
meets the cases below. Each was checked against the pinned definitions in `.cache/ocsf/1.10.0`:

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
- **Network classes.** `events/network/network.json` has `at_least_one` of `dst_endpoint` and
  `src_endpoint`. DNS Activity (4003) and HTTP Activity (4002) extend `network`
  (`events/network/dns_activity.json`, `http_activity.json`).
  - Sysmon 22 names no endpoint field. Its mapping today (`data-model/v1/mappings/sysmon.yaml`,
    kind `dns_query`) sets neither endpoint.
  - `http_activity.json` declares its own `constraints` (`at_least_one` of `http_request` and
    `http_response`). The pinned files do not say whether a child's `constraints` replace the
    parent's or add to them. This ADR takes the stricter reading: they add.
- **Endpoints with only a port or a location.** `network_endpoint`'s `at_least_one` list does not
  include `port`, `os` or `location`. When the source address is invalid and the source gives no
  name or ID, some endpoints carry only those:
  - Sysmon 3 and Windows 5140 today (`crates/sentinel-normalise/src/sysmon.rs`,
    `windows_security.rs`): an invalid `SourceIp`, `DestinationIp` or `IpAddress` leaves the
    endpoint with only `port`;
  - web-proxy `dst_endpoint` with no valid `dest_ip` and no `host`: only `port`;
  - Entra ID sign-in `src_endpoint` with no valid `ipAddress` and no `deviceDetail` name or ID:
    only `os` or `location`.

Three rules already stand, and they conflict with OCSF's requirement here:

- Invariant 1: never silently drop a Critical.
- Invariant 3: nothing left behind.
- The data-model rule: a well-formed record of a known kind is never dead-lettered because a value
  is odd. The odd value goes to `unmapped`, and the event goes on.

The canonical schema already differs from OCSF on system classes (`schemas/udm/v2/udm.schema.json`):
- `ocsf.WindowsServiceActivity` requires `win_service` and `device`, not `actor`;
- `ocsf.ProcessActivity` (1007) requires `process` and `device`, not `actor`;
- `ocsf.FileActivity` (1001) requires only `file`: not `actor`, not `device`.

`ocsf.ApiActivity`, `ocsf.DatastoreActivity` and `ocsf.FileHostingActivity` require `src_endpoint`.
`ocsf.NetworkEndpoint` has no required property, so `{}` is valid against `schemas/udm/v2`. No class
in the schema requires `src_endpoint` or `dst_endpoint` except 4001 (both), 6003, 6005 and 6006.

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
- **An endpoint carries only what the source vouches for.** It may hold only `port`, `os` or
  `location`. An endpoint with nothing in it is omitted, unless the canonical schema requires it
  (then it is `{}`, as above).
- **Never an empty `actor`.** `actor.json`'s `at_least_one` constraint is respected:
  - an actor is emitted only when at least one of its members is set;
  - where the canonical schema requires `actor` (6003, 6005, 6006), the mapping sets a member from
    a required source field;
  - where OCSF requires `actor` and the schema does not (1001, 1007), every mapping still sets one.
    Sysmon 1, 5, 10 and 11 and every `macos-eslogger` kind set `actor.process` or `actor.user`
    from required fields.
- **Where the source vouches for an endpoint, the mapping sets it.** Sysmon 22 (4003) sets
  `src_endpoint.hostname` from `winlog.computer_name`, the event's `Computer`. Sysmon writes event 22
  on the host that made the query, so the source vouches for the querying host. This meets
  `network`'s `at_least_one`. No observable comes from it: the host entity already comes from
  `device.hostname`. Plan 0006 step C3 adds the field to `sysmon.yaml`.

### 3. The record stays an event
A missing or unusable value in an OCSF-required attribute is not a reason to dead-letter. The
record keeps its class, its activity and every other attribute. Dead-lettering would drop the event,
which a Critical chain might need (invariant 1).

### 4. Every looser spot is named and tested
The normalised output is looser than OCSF 1.10.0 in exactly these places. Plan 0006 step C3 lists
each one in `data-model/v1/README.md`; until then this table is the list.

| Class | OCSF says | Sentinel output | When |
|---|---|---|---|
| Windows Service Activity (201004) | `actor` required (`system`) | `actor` omitted | The source names no actor (Windows 7045 today) |
| API Activity (6003), Datastore Activity (6005), File Hosting Activity (6006) | `src_endpoint` required, with at least one of its identifying attributes (`network_endpoint` `at_least_one`) | `src_endpoint` present; it may be `{}` | The source address is absent, `null`, empty or invalid |
| HTTP Activity (4002), web-proxy | `at_least_one` of `src_endpoint`, `dst_endpoint` (`network`) | neither endpoint | `client_ip` is invalid, `device` is absent, and there is no valid `dest_ip`, no `host` and no `dest_port` |
| Any endpoint: 4001 (Sysmon 3), 4006 (Windows 5140), 4002 `dst_endpoint`, 3002 `src_endpoint` (Entra ID) | the endpoint has at least one identifying attribute (`network_endpoint` `at_least_one`) | the endpoint holds only `port`, `os` or `location` | Its address field is absent, `null`, empty or invalid, and the source gives no name or ID for it |

The 4002 case is a valid record of a known kind. It stays an event (§3): `http_request` still says
what was requested. `client_ip` is kept in `unmapped`. Plan 0006 step C3 adds the vector
`web-proxy/edge-no-endpoint` for it.

The canonical schema is looser than OCSF in three more places, but every mapping still meets OCSF
there. These are not looser spots. The step C4 test pins them so that they do not become ones:

| Class | OCSF says | Canonical schema | Every mapping |
|---|---|---|---|
| File System Activity (1001) | `actor` and `device` required (`system`) | requires only `file` | sets `device` and a non-empty `actor` (Sysmon 11, eslogger `create`) |
| Process Activity (1007) | `actor` required (`system`) | requires `process` and `device` | sets a non-empty `actor` (Sysmon 1, 5, 10; eslogger `exec`, `exit`) |
| DNS Activity (4003) | `at_least_one` of `src_endpoint`, `dst_endpoint` (`network`) | requires only `query` | sets `src_endpoint.hostname` (Sysmon 22, §2) |

The step C vector test (plan 0006, step C4) asserts, over every `Ok` output:
- `{}` appears only as `src_endpoint` on 6003, 6005 and 6006. It appears only when that source's
  address field is absent, `null`, empty or invalid. No other endpoint is ever `{}`.
- An endpoint with none of `network_endpoint`'s identifying attributes appears only in a row of the
  first table, and only when that row's condition holds.
- A 4002 event with neither endpoint appears only under the 4002 row's condition.
- `actor: {}` never appears.
- Every 1001 and 1007 event carries a non-empty `actor`. Every 1001 event carries a `device`.
- Every 4003 event carries `src_endpoint.hostname`.
- A 201004 event has no `actor` only when the record names none.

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
  first table in §4 is its allow-list.
- Fingerprints and analysts must read a missing actor or an empty source endpoint as **unknown**,
  never as benign or internal.
- No schema or mirror change is needed. The schema accepts `src_endpoint: {}` and a 201004 event
  without `actor`, and both mirrors model them. No test yet shows that `{}` survives a round trip
  in each mirror unchanged. Plan 0006 step C11 adds one (an example both suites round-trip).
- Plan 0006 step C3 changes `sysmon.yaml` (`src_endpoint.hostname` on 22), `web-proxy.yaml` (an
  endpoint with nothing in it is omitted) and `data-model/v1/README.md` (the list in §4).
- The STIX mapping in the connector creates no IP observable from an empty endpoint, because there
  is no address in it.
- If a source later supplies the missing data, the mapping adds it. One example is the account
  that installed a service: plan 0006 open question A2 asks whether Winlogbeat's record of the
  event's security user is mapped. The looser spot then narrows; it never widens without an
  amendment here.
