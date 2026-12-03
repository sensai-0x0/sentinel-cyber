# ADR 0006: Canonical model on industry standards (OCSF 1.10.0, STIX 2.1, CloudEvents 1.0)

- Status: Accepted
- Date: 2026-12-03
- Amends: ADR 0003. Its decisions on closure, deterministic IDs, origin and the incident as the
  unit downstream all stand; this ADR replaces the *record layer* of UDM v1 with standards.

## Context
UDM v1 was Sentinel-specific: ECS-shaped events, custom findings, custom indicators. That
works inside Sentinel, but it means every source, every consumer and every analyst learns a private
dialect, and nothing interoperates with the wider ecosystem. In November 2026 the
vendor-neutral standards are mature:

| Concern | Standard (version, Nov 2026) | Why |
|---|---|---|
| Security events and findings | **OCSF 1.10.0** (released 2026-11-20) | Vendor-neutral, adopted across SIEM/XDR/data lakes; OpenSearch Security Analytics and Amazon Security Lake speak it; has Detection Finding (2004) and Incident Finding (2005) classes, ATT&CK `attacks`, `observables`, `unmapped`, `raw_data` |
| Threat intelligence | **STIX 2.1** (OASIS) | OpenCTI's native model |
| Techniques | **MITRE ATT&CK v20.1** | Pinned; note v20 renamed TA0005 to *Stealth* and added TA0112 *Defense Impairment* |
| Message envelope | **CloudEvents 1.0** (CNCF), AMQP protocol binding, structured mode | Standard envelope, routing metadata, tooling |
| Trace context | **W3C Trace Context** (`traceparent` CloudEvents extension) | End-to-end tracing from emitter to OpenCTI |
| Validation | **JSON Schema 2020-12** | Same as v1 |

ECS has converged into OpenTelemetry semantic conventions, which target observability
signals; OCSF is the security-event standard and the better fit for the canonical record.

## Decision
The canonical model, **UDM v2** (`schemas/udm/v2/`), has three layers:

1. **Envelope (CloudEvents 1.0).** Every message on the bus, and every raw record at rest, is a
   CloudEvent. Normalised OCSF records at rest are bare OCSF, since they are self-describing: `specversion`, `id` (deterministic), `source`, `type`
   (`com.github.sensai-0x0.sentinel.<kind>.<name>.v2`), `time`, `datacontenttype`, `subject`,
   plus extension attributes `sentinelorigin` and `traceparent`. Raw records carry the
   **source-native** log in `data`.
2. **Records (OCSF 1.10.0 profile).** Normalised events, detection findings and the incident
   finding are OCSF objects, using OCSF names, `*_id` enums, `type_uid = class_uid*100 + activity_id`,
   epoch-millisecond `time` (+ `time_dt` from the `datetime` profile). The supported classes are:
   File Activity 1001, Process Activity 1007, Authentication 3002, Network Activity 4001,
   SMB Activity 4006, Windows Service Activity 201004, Detection Finding 2004, Incident Finding 2005.
   The Sentinel profile adds only constraints, never new OCSF fields:
   - `metadata.uid` is the deterministic ID (`evt--`, `fnd--`, `inc--`)
   - `metadata.original_event_uid` points at the raw record (`log--`)
   - `metadata.labels` holds `origin:<value>`
   - `observables` are mandatory for every entity the event involves (their `value` = the entity key)
   - `unmapped` + `raw_data` keep every source field (nothing left behind at field level)
   - atomic intel hits use the OCSF `osint` profile, with `osint.uid` = the STIX indicator ID
3. **Sentinel bundle.** What the standards lack: the **incident bundle** that carries an OCSF
   Incident Finding *plus* all member detection findings, events, entities (an entity registry
   derived from OCSF observables), the ordered technique chain, STIX indicators and
   AnalysisNotes, closed under reference; plus `Scenario` ground truth for the harness.

Intel is **STIX 2.1** `indicator` objects (deterministic `indicator--<uuid5>` IDs, simple
equality patterns for atomic matching).

The integrity codes of ADR 0003 carry over, re-expressed over OCSF references
(`finding_info.related_events[].uid`, `finding_info.uid`, `observables`, `osint[].uid`).

UDM v1 is retired when the v2 mirrors land. It was never deployed, so no consumer needs a dual-read period.

## Consequences
- The normaliser is the only code that understands source-native formats. Everything
  downstream speaks OCSF.
- A pinned copy of the OCSF definitions (`scripts/fetch-ocsf.sh`, `.cache/ocsf/1.10.0/`) backs a
  drift test: every class, attribute and enum value the profile uses must exist in OCSF 1.10.0.
- Upgrading OCSF is a deliberate change: bump the pin, run the drift test, adjust the profile.
- OpenCTI mapping becomes OCSF → STIX, a well-trodden path.
