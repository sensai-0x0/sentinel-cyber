# ADR 0016: Monitoring and observability: OpenTelemetry, Prometheus, Loki, Tempo, Grafana

- Status: Proposed
- Date: 2026-12-04
- Numbered 0011, then 0013, on its branch; renumbered as both landed on `develop` first (0014 is left unused).
- Context docs: ADR 0002 (RabbitMQ), ADR 0005 (runtime topology), ADR 0007 (AI threat model), ADR 0015
  (production profile and flags), `docs/design/model-gateway.md`,
  ADR 0009 (pipeline runtime), `plans/0007-rust-pipeline-service.md` §6.4–6.6, `observability/README.md`,
  `deploy/README.md`
- Local stack built: `deploy/docker-compose.yml` runs every component named here except the
  Sentinel services themselves, which do not exist as runnable entry points yet.

## Context
A deployment of Sentinel must answer, at any moment:

1. **Is anything being lost?** Invariant 1 ("never silently drop a Critical") and invariant 3
   ("nothing left behind") are about the running system, not only about the tests.
2. **Is anything stuck?** Every hand-off is a durable queue (ADR 0005). A stalled consumer shows as
   a growing queue long before anyone notices missing incidents.
3. **Is the LLM tier behaving?** It must fail open, stay within budget, and leave the analysis
   network only through the allow-listing proxy (ADR 0007).
4. **Why did this incident look like this?** W3C `traceparent` already travels on every bus
   message (`schemas/bus-topology.v2.json`). Something has to collect it.

`sentinel_obs` (the SQLite store) records *what happened to each element* for audit and replay. It
is not a time-series or alerting system, and this ADR does not replace it.

Constraints from existing decisions:
- No event content in logs, metric labels or traces (rules/security.md, plan 0007 §6.5).
- Networks are segmented (ADR 0005). Monitoring must not become a flat network by the back door.
- Open source, self-hostable, no SaaS dependency: the exercise runs offline, and synthetic data
  must never leave (invariant 9).

## Requirements
| # | Requirement | Signal | Source |
|---|---|---|---|
| M1 | Queue depth, unacked, consumers and rates per Sentinel queue | metrics | RabbitMQ built-in `rabbitmq_prometheus` plugin (`/metrics/detailed`, vhost `sentinel`) |
| M2 | Dead letters are visible within a minute | metric + alert | M1, queues `sentinel.*.dead` |
| M3 | Broker resource alarms (memory, disk, file descriptors) | metric + alert | M1 |
| M4 | OpenSearch cluster health, indexing and search rates | metrics | `prometheuscommunity/elasticsearch-exporter` (works against the OpenSearch API) |
| M5 | Pipeline internals: throughput, stage latency, Critical publish latency, source lag, fail-opens, back-pressure | metrics | `sentineld /metrics` (plan 0007 §6.6, names fixed there) |
| M6 | LLM tier: calls, tokens, latency, outcome per model ID and prompt-template hash; budget exhaustion; fail-open rate | metrics | agent network `/metrics` (names below) |
| M7 | LLM egress decisions: every allowed and denied destination | logs + alert | egress proxy access log (host, status, bytes; never a path or body) |
| M8 | Connector admission and publish outcomes | metrics | connector `/metrics` (names below) |
| M9 | Container CPU, memory against limits, restarts | metrics | cAdvisor |
| M10 | Structured service logs, searchable, 7-day retention | logs | stdout JSON (the shared log normaliser) → Alloy → Loki |
| M11 | One trace per incident across simulator → pipeline → analysis → connector | traces | OTLP → OpenTelemetry Collector → Tempo. **Blocked on an ADR 0015 amendment** (see below) |
| M12 | Alerts routed once, grouped, with inhibition | alerts | Prometheus and Loki rulers → Alertmanager |

### Metric names for the Python services
Labels come only from bounded enums or validated configuration, never from event content.

| Metric | Type | Labels |
|---|---|---|
| `sentinel_analyst_runs_total` | counter | `analyst` (configured name), `outcome` (`sentinel_analysis.runner.Outcome`) |
| `sentinel_llm_calls_total` | counter | `model` (configured ID), `template` (prompt-template hash), `outcome` |
| `sentinel_llm_tokens_total` | counter | `model`, `direction` (`input`, `output`) |
| `sentinel_llm_call_seconds` | histogram | `model` |
| `sentinel_llm_budget_exhausted_total` | counter | `scope` (`entity`, `source`, `global`) |
| `sentinel_admission_rejected_total` | counter | `reason` (admission codes) |
| `sentinel_opencti_published_total` | counter | `severity` |

## Decision
Use the CNCF / Grafana open-source stack, each component in its standard role:

| Concern | Component | Why this one |
|---|---|---|
| Instrumentation standard | **OpenTelemetry** (OTLP) for traces; Prometheus exposition for metrics | OTLP is the vendor-neutral standard; plan 0007 already chose `prometheus-client` for `sentineld` |
| Collection gateway | **OpenTelemetry Collector** (contrib) | One OTLP endpoint; strips payload-bearing attributes (`gen_ai.prompt`, `messaging.message.body`, ...) as defence in depth |
| Metrics store, rules | **Prometheus** | De facto standard; native RabbitMQ support; pull model fits segmented networks |
| Alert routing | **Alertmanager** | Grouping, inhibition, silences; receivers from secrets per deployment |
| Logs | **Loki** + **Grafana Alloy** | Label-indexed, cheap; Alloy discovers containers by compose label; Loki ruler alerts on log patterns (M7) |
| Traces | **Tempo** | OTLP-native; trace-to-logs links in Grafana |
| Dashboards | **Grafana** | One pane over all of the above; provisioned from git, not edited by hand |
| Containers | **cAdvisor** | Standard container metrics |

Alternatives considered:
- **OpenSearch for logs** (already in the stack). Rejected: it is the SIEM's event store. Mixing
  Sentinel's own logs into the data it analyses blurs the boundary between system and subject, and
  ties log retention to SIEM sizing.
- **Elastic APM, Jaeger.** Jaeger is a fine trace store, but Tempo shares Grafana and Loki's
  operational model. Elastic APM adds licence questions.
- **VictoriaMetrics / Mimir.** Worth it at multi-cluster scale. Single-node Prometheus is enough
  until then. Prometheus remote-write keeps the door open.
- **SaaS observability.** Rejected: synthetic and TLP:AMBER material must not leave.

### Network placement (extends ADR 0005)
- `monitoring` (internal): Prometheus, Alertmanager, Loki, Tempo, Grafana, Alloy, exporters, and
  the collector. RabbitMQ and OpenSearch join it, so Prometheus can scrape them.
- `telemetry` (internal): the collector only. Services join it to push OTLP; nothing on it can
  reach Prometheus, Loki or Grafana.
- **Services never join `monitoring`.** To scrape a service, Prometheus joins that service's own
  network (`pipeline`, `analysis`, `intel`). Prometheus only pulls and exposes no write API.
- `ui` and `egress` are the only non-internal bridges. Both have inter-container traffic off, so
  neither is a shortcut between segments. Host ports bind to `127.0.0.1`.
- Alloy reads the Docker socket (read-only mount) to discover containers. The Docker API is still
  powerful, so Alloy sits only on `monitoring` and publishes no port. A Kubernetes deployment uses
  the node log files instead. cAdvisor reads the Docker and containerd sockets the same way, and is
  likewise unprivileged and confined to `monitoring`.

### What is alerted (deployed rules: `deploy/monitoring/prometheus/rules/`, `deploy/monitoring/loki/rules/`)
| Alert | Severity | Invariant / reason |
|---|---|---|
| Dead letters in any `sentinel.*.dead` | warning | 3: nothing left behind. A human reads them by ID |
| Queue with messages and no consumer, 5 min | warning | a stage is down |
| Incidents waiting for analysis > 100, 5 min | critical | 1: High and Critical are being delayed |
| RabbitMQ resource alarm | critical | publishers are blocked |
| OpenSearch red (critical), yellow 15 min (warning) | | production input path |
| p99 Critical publish latency > 5 s | critical | 1 |
| Source lag > 60 s | critical | ADR 0009 epoch commits not keeping up |
| Pipeline fail-open, channel blocked | warning | visibility of degraded paths |
| Analyst fail-open rate > 20 %, budget exhausted | warning | the LLM tier is effectively off |
| Connector admission rejections | warning | policy or contract drift |
| LLM egress denied (Loki) | warning | ADR 0007: misconfiguration, or an analyst reaching somewhere it must not |
| Target down, container near memory limit | warning | platform |

## Relation to ADR 0015 (production profile and flags)
ADR 0015 was accepted while this ADR was in draft. Where they meet:

| Topic | ADR 0015 | This ADR |
|---|---|---|
| LLM egress proxy | The registered flag `SENTINEL_LLM_PROXY_URL`, passed explicitly; `HTTP(S)_PROXY` and `NO_PROXY` denied everywhere (§5, §7) | Agrees. `llm-egress-check` uses that flag and sets no ambient variable; `scripts/deploy/tests/test_compose_env.py` holds every container to the §5 denylist |
| Proxy host | Registry `egress_proxy_hosts`: `egress-proxy` | The Compose service is named `egress-proxy` |
| Allowlist | `SENTINEL_LLM_EGRESS_ALLOWLIST`: https host names, no wildcards | The proxy renders the same variable and refuses wildcards, IPs, ports and schemes |
| `OTEL_*` | Ambient and denied: "no exporter is accepted" (§5) | **Conflicts** with M11 (OTLP traces). Traces stay **not adopted** until an amendment to ADR 0015 registers explicit flags for the OTLP endpoint (for example an `SENTINEL_OTLP_ENDPOINT` on the registry's fixed host list), passed to the SDK like the LLM proxy. Until then the collector and Tempo run, but no Sentinel service exports to them |
| Packaging alerts | Paging on `origin_policy` dead letters and on config-hash drift (§10) | Dead letters already alert. `origin_policy` paging and config-hash drift need the connector's and the services' metrics; they are added with those services |
| Container names | A container sees only registered names; host-side inputs mapped by Compose (§10) | Enforced by `scripts/deploy/tests/test_compose_env.py` for every `SENTINEL_*` name. `SENTINEL_ENV` is explicit on the simulator |

## Consequences
- `deploy/docker-compose.yml` runs this stack locally with every image pinned, and Grafana is
  provisioned with the datasources and the *Sentinel overview* dashboard.
- `sentineld` (plan 0007 P8) exposes `/metrics` on the `pipeline` network. When it lands,
  uncomment its scrape job and add Prometheus to `pipeline`. The same goes for the agent network and
  the connector.
- The Python services need a metrics dependency (`prometheus-client`) and, for traces, the
  OpenTelemetry SDK. Each is added with its reason in the commit (rules/security.md, supply chain).
- Model-call telemetry (ADR 0007 / rules/ai-security.md "Telemetry") lands as M6 metrics plus one log
  line per call. Prompts and completions are never exported: the collector deletes the `gen_ai`
  content attributes even if a library sets them.
- Production differences, not built here: TLS and auth between all monitoring components; mTLS for
  OTLP; Alertmanager receivers from secrets; long-term metrics storage via remote-write; log and
  trace storage on object storage; per-tenant limits in Loki.
