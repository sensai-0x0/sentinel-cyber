# Plan 0005: OpenCTI configuration for the Sentinel exercise

- Status: **Proposed**
- Decisions: ADR 0001 (Python publisher via pycti), ADR 0005 (runtime topology), ADR 0007 (ATLAS).
- Rules: `.agents/rules/opencti.md`, `.agents/rules/security.md`. Config: `threat-intel/config/opencti.yaml`,
  `threat-intel/config/feedback.yaml`.
- Owner: `opencti-integrator` (connector, config). `security-reviewer` signs off on accounts,
  markings and secrets.

## Goal
Stand up an **exercise** OpenCTI that receives Sentinel's High and Critical incidents as STIX 2.1,
links them to ATT&CK and ATLAS attack patterns, sightings of known indicators, and notes, and
feeds intel back to Sentinel's atomic fingerprints. The configuration should be reproducible,
pinned, least-privilege, and incapable of leaking synthetic data into production.

## Principles
1. **Pin one version everywhere.** Platform, worker and every connector image use the same tag,
   and the `pycti` pin in `threat-intel/connector` equals it (invariant 11). The exercise uses
   **`7.261127.0`**. Upstream compose files use `:latest`; we never do.
2. **The exercise instance is not production.** It is the only OpenCTI where
   `OPENCTI_ALLOW_SYNTHETIC=true`. Every synthetic object also carries a `SYNTHETIC` statement
   marking, so it is recognisable if it ever escapes (invariant 9).
3. **Secrets only from the environment.** This plan names variables. It never holds values.
   Values live in an untracked env file (shape in `.env.example`) or a secret manager.
4. **Least privilege.** Each connector has its own service account and confidence ceiling. Only
   the bootstrap uses the admin token.
5. **Reference, don't create.** Sentinel never creates attack patterns. It links to those the MITRE
   and ATLAS connectors imported (rule `opencti.md`).

## 1. Topology
OpenCTI runs from Filigran's official docker compose, OpenSearch variant, with its own
dependencies on its own Docker network `opencti` (ADR 0005). The Sentinel connector reaches the
platform over network `intel` and nothing else.

| Service | Image (pinned) | Notes |
|---|---|---|
| platform | `opencti/platform:7.261127.0` | `NODE_OPTIONS=--max-old-space-size=8096` (upstream default) |
| worker | `opencti/worker:7.261127.0` | 3 replicas (upstream default); raise if the work queue lags |
| search | `opensearchproject/opensearch:3.8.0` | **Separate cluster from the SIEM's OpenSearch.** Never share indices or credentials with the cluster Sentinel reads |
| redis | `redis:8.10.1` | |
| object store | S3-compatible (upstream uses `pgsty/silo`) | pin by digest, not `latest` |
| broker | `rabbitmq:4.3-management` | **OpenCTI's own broker.** Separate from Sentinel's RabbitMQ (stronger than ADR 0005's minimum of a separate vhost) |
| XTM One, xtm-composer | | **Off** for the exercise. Enable only once there's a reason to |

Sizing for a single-host exercise: ≥ 16 GB RAM (OpenSearch heap 4 GB via `ELASTIC_MEMORY_SIZE`,
platform 8 GB), 4+ vCPU, SSD. `ELASTICSEARCH__NUMBER_OF_REPLICAS=0` on one node.

## 2. Platform environment (names only)
| Variable | Purpose | Source |
|---|---|---|
| `APP__BASE_URL` | public URL (`https://…`, TLS at a reverse proxy) | config |
| `APP__ADMIN__EMAIL`, `APP__ADMIN__PASSWORD`, `APP__ADMIN__TOKEN` | bootstrap admin | secret |
| `APP__ENCRYPTION_KEY` | encrypts stored secrets | secret |
| `APP__HEALTH_ACCESS_KEY` | `/health` probe key | secret |
| `ELASTICSEARCH__URL`, `__USERNAME`, `__PASSWORD`, `__NUMBER_OF_REPLICAS` | search backend | URL config, password secret |
| `REDIS__HOSTNAME`, `REDIS__PORT` | cache, streams | config |
| `MINIO__ENDPOINT`, `__PORT`, `__USE_SSL`, `__ACCESS_KEY`, `__SECRET_KEY` | object store | keys secret |
| `RABBITMQ__HOSTNAME`, `__PORT`, `__PORT_MANAGEMENT`, `__MANAGEMENT_SSL`, `__USERNAME`, `__PASSWORD` | OpenCTI's broker | password secret |
| `SMTP__HOSTNAME`, `SMTP__PORT` | notifications | config |
| `PROVIDERS__LOCAL__STRATEGY` | local login. Add OIDC/SAML for anything beyond a lab | config |

TLS: terminate at a reverse proxy with a real certificate. Clients (pycti, connectors) verify it.
TLS verification stays on. Turning it off (`OPENCTI_SSL_VERIFY=false`, an `http://` URL or plain AMQP) is refused unless the dev-only `SENTINEL_DEV_INSECURE_TLS=true` is set, and never on the exercise instance (security rule).

## 3. Connectors
Every connector sets `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` (a fixed UUIDv4 per
connector, kept in config so re-deploys keep their state), `CONNECTOR_NAME`, `CONNECTOR_SCOPE`,
`CONNECTOR_LOG_LEVEL=info`, and `CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=true` with a
`CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT_CONFIDENCE_LEVEL`. The auto-created accounts land in the
`Connectors` group. **Do not rename or delete that group**: if it is missing, connectors silently
fall back to the admin token.

| Phase | Connector | Why | Key settings |
|---|---|---|---|
| 1 | `opencti` (default data) | Marking definitions, sectors, locations | confidence 100 |
| 1 | `mitre` | ATT&CK Enterprise attack patterns that Sentinel's chains link to | confidence 75; `MITRE_ENTERPRISE_FILE_URL` **pinned to ATT&CK v20.1** to match `/attack-lookup`; mobile, ICS and CAPEC optional; `MITRE_INTERVAL=7` |
| 1 | `mitre-atlas` | ATLAS attack patterns and mitigations (ADR 0007) | confidence 75; `CONNECTOR_DURATION_PERIOD=P7D`; `MITRE_ATLAS_URL`, see §3a |
| 1 | `import-file-stix`, `export-file-stix` | Manual import and analyst export | upstream defaults; export needs its own service account with "Bypass all capabilities" (upstream note) |
| 2 | **`sentinel`** (ours, `threat-intel/connector`) | Publishes High/Critical incidents | `EXTERNAL_IMPORT`; scope `[incident, observable, sighting, note, relationship]`; own service account; confidence ceiling **80** (machine output never outranks analyst-validated intel) |
| 3 | `cisa-known-exploited-vulnerabilities`, `cve` | Vulnerability context for exploitation findings | `cve` needs an NVD API key (secret) |
| 3 | `threatfox`, `urlhaus` | Free IOC feeds for the atomic matcher (feedback loop) | check current auth requirements in each README; confidence ≤ 50 until measured |
| 4 (optional) | `abuseipdb`, `virustotal`, `shodan` | Enrichment of observables | **Manual trigger only** (no auto-enrichment): enrichment would send synthetic and TLP:AMBER+ observables to third parties |

### 3a. ATLAS version lag (checked 2026-12-03)
The `mitre-atlas` connector's default source is `atlas-navigator-data/dist/stix-atlas.json`. That
file (matrix modified 2026-04-30) has 170 techniques and 35 mitigations. The release Sentinel pins,
ATLAS **2026.11**, has 235 and 44. ADR 0007 cites ten IDs the default file lacks:
AML.T0085.003, T0117, T0124, T0130, T0132, T0136 and AML.M0035, M0036, M0038, M0042.

Options, in order of preference:
1. **Convert and self-host**: `scripts/atlas_to_stix.py` (to write) turns the pinned,
   sha256-verified `ATLAS-2026.11.yaml` into a STIX 2.1 bundle with the same deterministic
   `attack-pattern` IDs the connector would produce. Serve it inside the `opencti` network and point
   `MITRE_ATLAS_URL` at it. Test: every ATLAS ID in the canonical model's enums and fingerprints
   resolves in OpenCTI.
2. Until then, the Sentinel connector **degrades gracefully**: an ATLAS ID with no attack pattern
   in OpenCTI becomes a label `atlas:<ID>` plus an external reference to
   `https://atlas.mitre.org/techniques/<ID>`. It never creates the attack pattern, and logs the miss
   with the ID only.
3. Re-check the navigator file on every ATLAS bump. When it catches up, drop the self-hosted bundle.

## 4. Platform settings (after first boot)
| Area | Setting |
|---|---|
| Author | Identity `Sentinel` (class `system`) created once. Its deterministic ID is used by the connector |
| Markings | Default for Sentinel output: **TLP:AMBER**. Honour stricter TLP from the incident (`honour_incident_tlp: true`). Create the statement marking **`SYNTHETIC - exercise data, not real activity`** and apply it to every synthetic bundle |
| Confidence | Group max confidence: Connectors 75–80 by connector; Analysts 90; Admins 100. Sentinel's UDM confidence 0..1 is rescaled to 0..100 and capped by the account |
| Rules engine (inferences) | **Off** at first, so what we see is what Sentinel sent. Enable selected rules in a later phase and measure the effect |
| Containers | Optional: a `Case-Incident` per Critical for analyst workflow. Sentinel never closes cases |
| Retention | A retention rule deletes objects carrying the `SYNTHETIC` marking after 30 days on the exercise instance |
| Users and groups | Groups `Analysts` (read, write notes, manage cases), `Connectors` (system), `Auditors` (read-only). Admin used only for bootstrap. 2FA or SSO for humans. Tokens rotated per exercise |
| Health | `/health?health_access_key=…` probed by compose healthchecks; key from env |

## 5. Sentinel connector settings (`threat-intel/config/opencti.yaml`)
Already present: author, default TLP, honour incident TLP, confidence scale, reference-only attack
patterns, notes per AnalysisNote, minimal raw fields, origin policy. Add:
- `atlas.missing_pattern: label_and_reference` (§3a, option 2).
- `markings.synthetic_statement: "SYNTHETIC - exercise data, not real activity"`.
- `confidence.ceiling: 80`.
- `admission.max_bundle_bytes` stays as plan 0002 set it.

## 6. Exercise phases and acceptance checks
| Phase | Do | Accept when |
|---|---|---|
| P0 Stand up | Pinned compose up; healthchecks green | `/health` OK; worker count 3; image tags all `7.261127.0`; `pycti.__version__` equals it |
| P1 Reference data | `opencti`, `mitre`, `mitre-atlas` run once | Attack-pattern count matches ATT&CK v20.1 Enterprise; every technique in the reference scenario resolves; ATLAS check of §3a reported |
| P2 Publish synthetic | Replay the golden incident through `sentinel.analysed` with `OPENCTI_ALLOW_SYNTHETIC=true` | One Incident, its observables, sighting of `203.0.113.50`, chain `uses` relationships, notes; `SYNTHETIC` and TLP:AMBER on all; **nothing left behind** (STIX mapper test passes against the live instance) |
| P3 Idempotency | Re-deliver the same bundle 5 times | Object counts unchanged; no duplicate relationships |
| P4 Policy | Publish a Medium incident and a synthetic bundle with `OPENCTI_ALLOW_SYNTHETIC=false` | Both dead-lettered with reasons; nothing in OpenCTI |
| P5 Feeds and feedback | Enable phase-3 connectors; run the feedback pull (`feedback.yaml`) | Atomic sets compiled under `threat-intel/processed/atomic/` (git-ignored); planted IOCs from a feed are matched by S0 |
| P6 ATLAS incidents | Publish an AI-targeted scenario (injection in event content, ADR 0007) | ATLAS attack patterns linked (or labelled per §3a); injection payload appears only as quoted data in notes, never as rendered links |
| P7 Teardown | Retention rule or `docker compose down -v` | No synthetic data remains |

## 7. Work breakdown
| # | Owner | Deliverable | Proving test |
|---|---|---|---|
| 1 | opencti-integrator | `deploy/opencti/compose.override.yml` (pins, networks, no XTM One), env names in `.env.example` | `docker compose config` shows only pinned tags |
| 2 | opencti-integrator | `scripts/opencti-bootstrap.py`: author identity, SYNTHETIC marking, groups, confidence caps (idempotent, via `OpenCTIApiClient`) | Running twice changes nothing |
| 3 | opencti-integrator | ATLAS missing-pattern fallback in the STIX mapper | Unit test with a fake client lacking AML.T0136 |
| 4 | opencti-integrator | `scripts/atlas_to_stix.py` and its test | Every pinned ATLAS ID resolves after import |
| 5 | opencti-integrator | `@pytest.mark.integration` tests for P2–P4 | Pass against the local stack |
| 6 | security-reviewer | Review accounts, markings, TLS, enrichment settings | APPROVE |

## Status
Proposed. `/local-stack` will start this once item 1 exists.
