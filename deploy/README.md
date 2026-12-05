# deploy/: the local stack

Everything Sentinel needs to run on one machine, in Docker. The topology follows ADR 0005; the
monitoring follows ADR 0016. Every image is pinned and every host port binds to `127.0.0.1`.

## Start

```bash
deploy/init-env.sh                                    # once: deploy/.env with fresh secrets (0600, git-ignored)
docker compose -f deploy/docker-compose.yml up -d     # broker, OpenSearch, egress proxy, monitoring
```

`rabbitmq-init` runs once per `up`. It imports the topology and creates one broker user per
service, then exits 0. Run `docker compose -f deploy/docker-compose.yml ps -a` to check it.

| Profile | Adds | Command |
|---|---|---|
| (default) | RabbitMQ, OpenSearch, egress proxy, Prometheus, Alertmanager, Loki, Tempo, OTel Collector, Alloy, Grafana, cAdvisor, OpenSearch exporter | `up -d` |
| `sim` | the simulator, publishing to `sentinel.raw` | `--profile sim up -d simulator` |
| `check` | the LLM egress routing check | `--profile check run --rm llm-egress-check` |
| `intel` | OpenCTI 7.261127.0 and its own dependencies (plan 0005) | `--profile intel up -d` |

`intel` needs at least 16 GB of memory for Docker (plan 0005 §1). The default stack fits in about 4 GB.
Simulator pace: `SENTINEL_SIM_SPEED` (simulated seconds per wall second, default 60).

## Where things are

| URL | What | Login |
|---|---|---|
| http://127.0.0.1:3000 | Grafana, *Sentinel / Sentinel overview* dashboard | `admin`, `GRAFANA_ADMIN_PASSWORD` |
| http://127.0.0.1:3000 | Grafana, *Start here / Is Sentinel healthy?* (plain English) | `GRAFANA_VIEWER_LOGIN`, `GRAFANA_VIEWER_PASSWORD` (read-only) |
| http://127.0.0.1:15672 | RabbitMQ management | `RABBITMQ_DEFAULT_USER` / `_PASS` |
| http://127.0.0.1:9090 | Prometheus (targets, rules, alerts) | none |
| http://127.0.0.1:9093 | Alertmanager | none |
| http://127.0.0.1:9200 | OpenSearch (SIEM store; security plugin off, loopback only) | none |
| 127.0.0.1:5672 | AMQP, for a service run on the host | its broker user |
| 127.0.0.1:4317 / 4318 | OTLP gRPC / HTTP, for a service run on the host | none |
| http://127.0.0.1:8080 | OpenCTI (`intel`) | `OPENCTI_ADMIN_EMAIL` / `_PASSWORD` |

## A plain-English login

`grafana-init` creates a read-only Grafana login (role Viewer) for someone who is not technical.
Her home page is *Is Sentinel healthy?*. It describes the system as a mail room and gives one overall
answer:

| Answer | When |
|---|---|
| All good | the broker is up, has room, and nothing has been dead-lettered |
| Worth a look | at least one message is in a `sentinel.*.dead` queue |
| Something is wrong | the broker is down, or a memory or disk alarm has paused publishers |

The other panels show messages arriving and handed on, the waiting count at each stage, and how
many stages have no consumer yet (3 until the services exist). Everything she sees is checked by
`scripts/deploy/tests/test_plain_status.py`: no jargon, and only series the broker really exports.
She cannot edit, save, delete or explore.

To give her the login:

```bash
grep '^GRAFANA_VIEWER_' deploy/.env      # run this yourself; send the password by a private channel
```

Change `GRAFANA_VIEWER_LOGIN` or `GRAFANA_VIEWER_PASSWORD` in `deploy/.env`, then
`docker compose -f deploy/docker-compose.yml up -d --force-recreate grafana-init`. The run is
idempotent and syncs the password to `deploy/.env`.

## Networks

There is no single shared network: RabbitMQ is the one shared hop (ADR 0005). Traffic between
stages goes through the broker, and each broker user can publish or consume only its own stage.

| Network | Internal | Members |
|---|---|---|
| `emit` | yes | simulator, rabbitmq |
| `pipeline` | yes | rabbitmq, opensearch (sentineld when it exists) |
| `analysis` | yes | rabbitmq, egress-proxy (the agent network when it exists) |
| `intel` | yes | rabbitmq, opencti (the connector when it exists) |
| `admin` | yes | rabbitmq, rabbitmq-init |
| `monitoring` | yes | the monitoring components; rabbitmq and opensearch, so they can be scraped |
| `telemetry` | yes | otel-collector (services join it to push OTLP) |
| `opencti` | yes | OpenCTI and its dependencies |
| `egress` | no, icc off | egress-proxy: the only route to the LLM API |
| `ui` | no, icc off | services with a host port; carries no container-to-container traffic |

A service on both `monitoring` and `ui` has a `mon-<name>` alias that resolves only on
`monitoring`. Monitoring components use that alias, because `ui` carries no container-to-container traffic.

## Broker topology

`rabbitmq/definitions.json` and `rabbitmq/permissions.tsv` are generated from
`schemas/bus-topology.v2.json`. Never edit them by hand:

```bash
python3 -I scripts/deploy/render_rabbitmq.py            # regenerate
python3 -I scripts/deploy/render_rabbitmq.py --check    # the gate in scripts/verify.sh data
```

No service user may configure anything: the topology belongs to these definitions. Every service
user is created with no tags. The pipeline's own dead-letter headers are trusted only while no user
on the vhost carries the `impersonator` tag (`dead_letter_headers` in the topology), and a test
holds `rabbitmq/init.sh` to that.

## LLM egress

The analysis network is internal. Its only way out is `egress-proxy` (Squid). The proxy allows
only `CONNECT :443` to exact hosts in `SENTINEL_LLM_EGRESS_ALLOWLIST`, a comma-separated list in
`deploy/.env`. It refuses everything else: plain HTTP, IP literals, private and link-local
addresses, other ports, and every host not on the list. An empty list denies all. A malformed
entry stops the proxy from starting.

```bash
docker compose -f deploy/docker-compose.yml --profile check run --rm llm-egress-check
```

The check runs where the agent network will run, on `analysis`. Like the model gateway
(`docs/design/model-gateway.md`), it passes the registered `SENTINEL_LLM_PROXY_URL` explicitly and
sets no ambient proxy variable (ADR 0015 §5). It proves:
direct egress is blocked, each refusal above holds, internal services are unreachable through the
proxy, the broker is reachable directly, and each allow-listed host completes TLS through the proxy.
Each proxy decision is a JSON log line in Loki (`{service="egress-proxy"}`). A denial raises
`LlmEgressDenied`.

## Environment names (ADR 0015)

No container sets an ambient variable from the registry's denylist (`HTTP(S)_PROXY`, `NO_PROXY`,
CA overrides, `OTEL_*`). Every `SENTINEL_*` name a container sees is registered in
`schemas/config/v1/flags.json`. Host-side inputs such as `SENTINEL_AMQP_PASSWORD_<SERVICE>` are
mapped by Compose to other names inside the container. Sentinel services set `SENTINEL_ENV`
explicitly. `scripts/deploy/tests/test_compose_env.py` checks all of this. OTLP export from Sentinel
services waits for an ADR 0015 amendment (ADR 0016).

## Teardown

```bash
docker compose -f deploy/docker-compose.yml --profile '*' down        # keep volumes
docker compose -f deploy/docker-compose.yml --profile '*' down -v     # drop all data, including ground truth
```

## Not here yet
- `sentineld` (plan 0007), the agent network and the OpenCTI connector: no runnable entry point
  yet. Their networks, broker users and scrape jobs (commented in
  `monitoring/prometheus/prometheus.yml`) are ready.
- The simulator does not write ground truth yet. The `restricted_ground_truth` volume is mounted only into it.
- OpenCTI bootstrap (plan 0005 §7 item 2) and the ATLAS connector are not built. The `intel`
  profile has been validated with `docker compose config` only, not started.
- Production differences: TLS and auth everywhere, real Alertmanager receivers, and long-term storage (ADR 0016).
