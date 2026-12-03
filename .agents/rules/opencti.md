---
paths:
  - "python/src/**"
  - "python/tests/**"
---

# OpenCTI modelling rules

## Integration pattern
- Publish as an OpenCTI **connector** (`pycti.OpenCTIConnectorHelper`) that sends STIX 2.1
  bundles (`send_stix2_bundle`). This goes through OpenCTI's own queue and workers, so it
  gets back-pressure, retries and work tracking. Use direct `OpenCTIApiClient` calls only
  for reads (e.g. pulling indicators back for atomic fingerprints).

## Mapping a UDM Incident to STIX
| UDM (inside the Incident) | STIX / OpenCTI |
|---|---|
| Incident | `Incident` (`incident_type: alert`, `severity`, `source` = "Sentinel", `first_seen`/`last_seen`) |
| Entities (host, user, process, file, ip, domain, url, …) | Observables (`Hostname`, `User-Account`, `Process`, `File`, `IPv4-Addr`, `Domain-Name`, `Url`, …) linked `related-to` the Incident |
| Technique chain | one `uses` relationship Incident → existing `Attack-Pattern` per step (looked up by `x_mitre_id`, never created), with `start_time`/`stop_time` from the step |
| Findings | relationship confidence (0–100) and evidence in the relationship description |
| Indicators carried by the incident | `Sighting` of the existing `Indicator`, `where_sighted` = Sentinel identity |
| Events | summarised in a `Note` (timeline: timestamp, action, entities, minimal attributes; PII-minimised) |
| `triage_reasons` | Incident `description` (markdown) |
| AnalysisNotes | one `Note` each, authored by the analyst name, claims listed with their evidence IDs |

**Nothing left behind:** every member of the incident must be represented by an object, a
relationship or Note content. The STIX mapper has a test that checks this for the example incident.

## Idempotency
- Every STIX ID is deterministic: use pycti's `generate_id` helpers
  (e.g. `Incident.generate_id(name, created)`), seeded from the UDM incident `id`. Re-sending an alert
  must upsert, not duplicate. Delivery is at-least-once; correctness comes from idempotency.
- Every object carries an author `Identity` (Sentinel) and the default marking.

## Versioning
- `pycti` version == OpenCTI platform version. Check before debugging any API oddity.
