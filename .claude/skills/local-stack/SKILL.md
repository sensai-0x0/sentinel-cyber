---
name: local-stack
description: Start, check, or stop the local development stack (RabbitMQ with the sentinel vhost, OpenSearch, the LLM egress proxy, and the monitoring stack; OpenCTI behind the intel profile) using docker compose, run the simulator, and verify LLM egress routing.
argument-hint: "[up|status|check|sim|down]"
---

**Precondition:** Docker must be available (`docker info`). If it is not (common in cloud sessions),
say so and stop. The stack is `deploy/docker-compose.yml`; `deploy/README.md` is the reference.
Use `C="docker compose -f deploy/docker-compose.yml"` below.

- `up`: run `deploy/init-env.sh` (idempotent; it prints key names only; never print `deploy/.env`),
  then `$C up -d`. Confirm `rabbitmq-init` exited 0 (`$C ps -a`). Poll and report ready or not ready,
  with the time each took:
  - RabbitMQ: `docker exec sentinel-rabbitmq-1 rabbitmq-diagnostics -q check_running`
  - OpenSearch: `http://127.0.0.1:9200/_cluster/health`
  - Prometheus: `http://127.0.0.1:9090/-/ready`, then every target in `/api/v1/targets` is `up`
  - Grafana: `http://127.0.0.1:3000/api/health`
  Add `--profile intel` only if the user asks for OpenCTI and Docker has at least 16 GB of memory.
- `status`: container states (`$C ps -a`), the health checks above, queue depths
  (`docker exec sentinel-rabbitmq-1 rabbitmqctl -q list_queues -p sentinel name messages consumers`),
  and firing alerts (`http://127.0.0.1:9093/api/v2/alerts`).
- `check`: `$C --profile check run --rm llm-egress-check`. Report each PASS, FAIL or SKIP line as printed.
- `sim`: `$C --profile sim up -d simulator`, then show the `sentinel.raw.normalise` depth growing.
- `down`: `$C --profile '*' down`. Keep volumes unless the user asks to drop them (`-v` also deletes
  the `restricted_ground_truth` volume).

Never read or print `deploy/.env`. Credentials stay in the containers' environment.
