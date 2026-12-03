---
name: local-stack
description: Start, check, or stop the local development stack (OpenSearch, OpenCTI with its dependencies, and RabbitMQ with the sentinel vhost) using docker compose, and seed sample data.
argument-hint: "[up|status|down|seed]"
---

**Precondition:** `deploy/docker-compose.yml` must exist, and Docker must be available (`docker info`).
If the compose file is missing, offer to have `architect` design it. It should cover OpenSearch,
the OpenCTI platform + worker + its Redis/MinIO/RabbitMQ/OpenSearch, a `sentinel` vhost and
user on that RabbitMQ, and the MITRE ATT&CK connector. If Docker is unavailable (common in cloud
sessions), say so and stop.

- `up`: `cp -n .env.example .env` if missing (never print `.env`), `docker compose -f deploy/docker-compose.yml up -d`,
  then poll health: OpenSearch `/_cluster/health`, OpenCTI `/health`, RabbitMQ management `/api/health/checks/alarms`.
  Report each as ready/not ready with the time it took.
- `status`: container states plus the same health checks.
- `seed`: load sample events into an OpenSearch index and confirm ATT&CK attack-patterns are
  present in OpenCTI.
- `down`: `docker compose ... down` (keep volumes unless the user asks to drop them).
