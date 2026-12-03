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

## Mapping a TriagedAlert to STIX
| Sentinel | STIX / OpenCTI |
|---|---|
| The alert itself | `Incident` (`incident_type: alert`, `severity` = wire severity, `source` = "Sentinel") |
| Host, user, process, file, IP, domain in the event | Observables (`Hostname`, `User-Account`, `Process`, `File`, `IPv4-Addr`, `Domain-Name`) linked `related-to` the Incident |
| `fingerprints[].attack_technique` | `uses` relationship Incident → existing `Attack-Pattern` (looked up by `x_mitre_id`, never created) |
| Atomic intel hit | `Sighting` of the existing `Indicator`, `where_sighted` = our identity |
| `triage_reasons` + evidence | Incident `description` (markdown) and an attached `Note` |
| `fingerprints[].confidence` | `confidence` (0–100) on the relationship |

## Idempotency
- Every STIX ID is deterministic: use pycti's `generate_id` helpers
  (e.g. `Incident.generate_id(name, created)`), seeded from `alert_id`. Re-sending an alert
  must upsert, not duplicate. Delivery is at-least-once; correctness comes from idempotency.
- Every object carries an author `Identity` (Sentinel) and the default marking.

## Versioning
- `pycti` version == OpenCTI platform version. Check before debugging any API oddity.
