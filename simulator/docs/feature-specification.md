# Sentinel Layer: Synthetic Enterprise Operations Environment

> Requirements baseline, moved from the retired `sentinel_synthetic_enterprise/` starter. Where it
> differs from the decisions since (ADR 0005: CloudEvents to RabbitMQ; ADR 0006: OCSF canonical
> model; secret seed), the ADRs and `simulator/AGENTS.md` win.

**Feature ID:** SENT-REQ-001  
**Version:** 0.1.0  
**Status:** Consolidated requirements baseline  
**Deployment:** Local  
**SIEM:** Wazuh  
**Event store/search:** OpenSearch  
**Threat intelligence:** OpenCTI  
**Detection modes:** Deterministic, LLM-assisted and hybrid

## 1. Objective

Provide a reproducible, low-alert-frequency synthetic enterprise environment that streams
realistic telemetry through the same collection and indexing path used by Sentinel Layer.
It must support fair comparison of deterministic and LLM-based detection over immediate,
historical and long-horizon behavioural windows.

The simulator knows the scenario labels; the detection system does not. Ground truth is
isolated and joined to detection results only by the independent evaluator after a run.

## 2. Confirmed simulation profile

| Dimension | Decision |
|---|---|
| Organisation | Mixed enterprise |
| Location/context | Australian company with global teams |
| Duration | Seven simulated days |
| Endpoints | 500 |
| Windows | 300 (60%) |
| macOS | 125 (25%) |
| Linux | 75 (15%) |
| Customers | 10,000 synthetic records |
| Financial data | 50,000 synthetic transactions |
| Event rate | 1-5 events/sec average, variable over time |
| Malicious incidents | 4-7 per week |
| Obvious incidents | 3 |
| Subtle incidents | 1-4 |
| Identity/cloud | Microsoft Entra ID, Microsoft 365, Azure |
| Data | Synthetic only, no real personal or financial data |
| Identity representation | Synthetic employee identities plus pseudonymous IDs |
| Identity mapping | Separate restricted mapping store |
| Access policy | RBAC + sensitivity + contextual access |
| Behavioural baselines | Individual, department and peer-group |
| LLM input | Pseudonymous metadata and event fields only |
| Provenance | Preserve source provenance and audit identity-resolution access |

The event rate yields approximately 604,800 to 3,024,000 events over seven days at a
constant average of 1-5 events/sec. Realistic variable-rate generation should include
business-hour peaks, quiet periods, global-team activity and scheduled maintenance.

### Initial modelling assumptions (not user-confirmed)

The following are provisional generator defaults and should remain configurable:
- Approximately 400 human users and 100 service/shared identities.
- Department populations spanning executive, finance, IT/engineering, operations,
  sales/customer teams and other corporate functions.
- Australian business-hours activity with global-team and approved after-hours activity.
- A single synthetic Wazuh collection agent initially, carrying 500 simulated endpoint
  identities in event payloads.

## 3. Critical assets

1. Identity infrastructure and privileged accounts.
2. Customer and financial information.

Supporting high-value assets include Azure infrastructure, source-code repositories and
Microsoft 365. The initial risk model should prioritise identity compromise and access to
customer/financial records.

## 4. Data classification and identity privacy

Suggested classification levels:
- Public
- Internal
- Confidential
- Restricted
- Critical

Customer records and financial transactions are synthetic and carry classification labels.
Employee names are synthetic. Detection uses stable pseudonymous IDs such as `user_0042`,
`service_0014` and `endpoint_0081`.

The identity mapping store is separate from event indices and detection context. Identity
resolution requires approval according to case sensitivity and creates an audit record.
The LLM receives pseudonymous metadata and event fields only; it must not receive the
identity mapping or synthetic employee names by default.

## 5. Telemetry families

Initial event families:
1. Identity and authentication.
2. Endpoint and process metadata.
3. Network and DNS.
4. File integrity.
5. Privilege and account changes.
6. Cloud control-plane and Azure activity.
7. Microsoft 365 and application activity.
8. Business data access, including customer and financial records.

Events should preserve event time, ingestion time, source, source event identity, schema
version, entity references, classification and provenance.

## 6. Threat narratives

Initial benchmark catalogue: three obvious and three subtle narratives. Each run selects
4-7 incidents while preserving the benchmark's expected mix. Random seed and scenario
selection are recorded in evaluator-only metadata.

### Obvious scenarios
- **T01 - Known malicious indicator observed:** exact match against a trusted synthetic
  threat-intelligence fixture. Expected immediate deterministic detection and eligible
  OpenCTI indicator/sighting submission.
- **T02 - Privileged identity compromise indicators:** a clearly defined combination of
  unusual authentication and privileged access events. Loop 1 detects explicit evidence;
  Loop 2 supplies relevant identity/device history.
- **T03 - Sensitive-data access policy violation:** an identity attempts or performs an
  access that violates the configured contextual/sensitivity policy. Produce a finding
  with the policy version, resource classification and source evidence.

### Subtle scenarios
- **T04 - Gradual service-account access deviation:** service identity relationships and
  access profile drift over several days. Expected Loop 2 and Loop 3 contribution.
- **T05 - Unusual customer-record access:** activity remains technically permitted but
  deviates from the individual's, department's and peer group's normal pattern. Expected
  historical and long-horizon analysis.
- **T06 - Emerging identity-endpoint relationship:** a new user/device/application
  relationship develops gradually. Expected Loop 3 hypothesis and evidence-backed
  investigation candidate.

Scenarios must be represented as harmless synthetic event sequences. Do not execute real
attacks or use live malware, exploitation, persistence or exfiltration tooling.

## 7. Benign and ambiguous controls

Include legitimate lookalikes:
- Global employee working outside Australian business hours.
- Approved administrator maintenance.
- Developer using a new test environment or diagnostic tool.
- Scheduled service-account activity.
- Finance workload spikes.
- Approved customer-support escalation involving unusual record volume.
- Endpoint reassignment.
- Delayed, duplicated, reordered and incomplete events.

The benchmark must include benign cases with similar surface characteristics to malicious
scenarios. Otherwise, false-positive performance will be overstated.

## 8. Three-loop intelligence architecture

The loops are independent services with distinct responsibilities, time horizons and
versioned assessments. They exchange evidence and hypotheses, not uncontrolled authority.

### Loop 1 - Immediate event interpretation
- Triggered by incoming events and explicit analyst/system queries.
- Validate and normalise events.
- Run deterministic rules and policy checks immediately.
- LLM may interpret context or produce a candidate assessment asynchronously.
- Create/update findings and apply explicit escalation policy.
- Never block deterministic high-confidence escalation on LLM latency.

### Loop 2 - Historical context and similarity
- Triggered by new findings, analyst requests and scheduled queries.
- Retrieve related events from OpenSearch.
- Use exact indicator, entity, temporal, rule-family and behavioural similarity.
- Attach supporting and contradictory evidence.
- Structured matching is authoritative for exact fields; semantic retrieval is optional
  candidate context, not proof.

### Loop 3 - Long-horizon behavioural intelligence
- Scheduled/adaptive epoch over rolling history (initial proposed daily review over
  30-day history; this schedule is not yet user-confirmed).
- Aggregate entity activity and compare individual, department and peer-group baselines.
- Identify drift, emerging relationships and rare recurring patterns.
- Generate hypotheses and proposed detection-rule changes.
- Require human approval before changing detection policy.

### Authority boundaries
- Loop 1 may create findings and policy-qualified escalations.
- Loop 2 may enrich findings with historical evidence.
- Loop 3 may generate trend observations and rule proposals.
- No loop may silently rewrite prior assessments.
- No autonomous endpoint remediation is included in this feature.
- Every assessment stores input evidence references, configuration/rule version, timestamp
  and correlation ID.

## 9. Streaming and storage architecture

Recommended initial path:

`Python simulator -> JSONL -> synthetic Wazuh agent -> Wazuh manager -> OpenSearch -> Sentinel`

Use one synthetic Wazuh collector agent initially, with simulated endpoint IDs in event
payloads. This keeps the local deployment lightweight while exercising Wazuh collection,
decoding, rules and indexing. Add OS-specific agents later if collector behaviour itself
needs testing.

Recommended evolution path:
- Add NATS JetStream when independent durable consumers, replay and back-pressure are
  needed.
- Keep publisher interfaces abstract so JSONL, NATS and replay publishers can coexist.
- Do not build multiple transport paths before the Wazuh-native path passes integration
  tests.

### OpenSearch index families
- `wazuh-alerts-*`: Wazuh rule-triggered alerts.
- `wazuh-archives-*`: retained ordinary events, if JSON archives are enabled.
- `sentinel-findings-*`: Sentinel findings.
- `sentinel-assessments-*`: deterministic and LLM assessments.
- `sentinel-entities-*`: derived entity snapshots.
- `sentinel-trends-*`: long-horizon observations.
- `sentinel-audit-*`: application and analyst audit records.

Ground truth must not be stored in any index readable by Sentinel detection services.
Use explicit mappings, timestamp fields, bounded retention and local storage monitoring.
Enabling Wazuh JSON archives increases storage consumption and must be accompanied by
retention and index lifecycle settings.

## 10. OpenCTI escalation

OpenCTI is a threat-intelligence destination, not the live event bus or general case store.

Immediate submission candidates:
- Exact trusted malicious hash, domain or IP match.
- Confirmed malicious synthetic test indicator in an isolated test workspace.
- High-confidence, evidence-backed threat indicator meeting configured policy.

Do not automatically submit every unusual event, policy violation or LLM-only suspicion.
A sensitive-data policy violation may remain a Sentinel finding unless it contains a
qualifying threat indicator.

Use provenance, confidence, timestamps and appropriate markings. Model indicators,
observed sightings and evidence-supported relationships distinctly. Record OpenCTI object
IDs and submission outcomes in Sentinel.

## 11. Deterministic, LLM and hybrid evaluation

Run three comparable paths against the same event stream and evidence permissions:
1. Deterministic-only.
2. LLM-assisted-only.
3. Hybrid.

The LLM must not receive scenario IDs, labels, expected outcomes or identity mapping.
Record model/version, prompt version, evidence IDs, context, structured output, abstention,
latency and token usage. Keep LLM findings separate from deterministic findings.

### Metrics
- Precision, recall and F1.
- False positives per simulated day.
- Detection latency from first qualifying event.
- Detection horizon required.
- Evidence completeness and provenance.
- Confidence calibration.
- Loop 2 retrieval relevance.
- Loop 3 trend false-discovery rate.
- Replay consistency.
- LLM output consistency across repeated identical assessments.
- Cost and latency per assessment.

Accuracy alone is not an adequate metric for sparse-threat datasets. Include benign controls
and report false positives per simulated day.

### Evaluation profiles
- LF-01: isolated event within 24 hours.
- LF-02: weak signals over seven days.
- LF-03: behavioural drift over 30 days.
- LF-04: longer trend over 90 days.

The seven-day Australian enterprise run is the first operational benchmark; longer
profiles can reuse the same world model and accelerated simulation clock.

## 12. API and emitter requirements

Simulator control plane:
- `POST /sim/v1/simulations`
- `POST /sim/v1/simulations/{id}/start`
- `POST /sim/v1/simulations/{id}/pause`
- `POST /sim/v1/simulations/{id}/resume`
- `POST /sim/v1/simulations/{id}/stop`
- `PATCH /sim/v1/simulations/{id}/clock`
- `GET /sim/v1/simulations/{id}/status`
- `GET /sim/v1/scenarios`
- `POST /sim/v1/scenarios/{id}/run`
- `GET /sim/v1/evaluations/{id}`

Emitter components:
- World model: organisation, users, endpoints, applications and resources.
- Background generators: identity, endpoint, network, database, cloud and business events.
- Scenario scheduler: schedules labelled narratives without leaking labels.
- Event normaliser: validates versioned event contracts.
- Publisher: JSONL initially, with NATS and replay adapters later.
- Ground-truth writer: isolated evaluator-only output.

## 13. Acceptance criteria

1. 500 endpoint identities match the 60/25/15 OS distribution.
2. Synthetic population includes 10,000 customers and 50,000 financial transactions.
3. Seven simulated days produce 1-5 events/sec average in real-time mode, with variable
   business/global activity.
4. A run contains 4-7 malicious incidents, including three obvious and 1-4 subtle.
5. Benign lookalikes are present.
6. Events pass schema validation and have unique stable IDs.
7. Source provenance, event time and ingestion time are retained.
8. Ground-truth labels and scenario identifiers are inaccessible to detection.
9. Wazuh collects JSONL events and OpenSearch can search ordinary events and alerts.
10. Replaying a fixed seed reproduces the same underlying event/scenario sequence.
11. Loop 1, Loop 2 and Loop 3 produce separately versioned assessments.
12. LLM context contains pseudonymous metadata only.
13. OpenCTI receives only policy-qualified intelligence submissions.
14. Identity resolution is permissioned and audited.
15. Local deployment and replay are documented and repeatable.

## 14. Delivery phases

1. World model and synthetic identity/resource population.
2. Canonical event schema and normal business event generators.
3. JSONL publisher and Wazuh collection integration.
4. Scenario scheduler and isolated ground truth.
5. Accelerated clock, replay and deterministic seeds.
6. Loop 1 deterministic and LLM evaluation.
7. Loop 2 historical retrieval and correlation.
8. Loop 3 baselines, drift and trend hypotheses.
9. OpenCTI adapter and policy gate.
10. Benchmark harness, reporting and local deployment hardening.

## 15. Outstanding decisions

The following were proposed but not explicitly confirmed:
- Exact industry composition and department headcount.
- Human-user/service-account population split.
- Precise event-rate distribution and business-hour profile.
- Whether to use one Wazuh collector agent or OS-specific collector agents after the
  initial prototype.
- NATS introduction timing.
- Loop 3 epoch and history window.
- LLM provider/runtime and model.
- Exact OpenCTI confidence/provenance thresholds.
- Retention periods and local hardware resource budget.
