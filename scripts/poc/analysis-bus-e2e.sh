#!/usr/bin/env bash
# End-to-end proof of concept of the analysis half over a real RabbitMQ (no OpenCTI needed):
#   bridge -> sentinel.incidents -> sentinel-analysis (fake model) -> sentinel.analysed -> tap
#
#   scripts/poc/analysis-bus-e2e.sh            # integration tests, then a CLI walk-through
#   scripts/poc/analysis-bus-e2e.sh 56722            # another host port
#   KEEP_BROKER=1 scripts/poc/analysis-bus-e2e.sh  # leave the broker running afterwards
#
# Starts a throwaway RabbitMQ 4 on 127.0.0.1 with a random password (never printed or on a command
# line; the image is pinned by digest),
# declares the v2 topology with sentinel-declare-topology, and removes the container on exit.
# For the full local stack (per-service users, networks, egress proxy) see deploy/.
set -euo pipefail

cd "$(dirname "$0")/../.."
NAME="sentinel-analysis-poc-$$"
PORT="${1:-56720}"
IMAGE="rabbitmq:4-management@sha256:d74949457982b2e9d353f8c983f6b490b3b19b83c75209761c338df4c886fc52"
PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

cleanup() {
  local status=$?
  [[ -n "${KEEP_BROKER:-}" ]] || docker rm -f "$NAME" >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

# The password reaches the container through the environment, never the command line (ps).
export RABBITMQ_DEFAULT_PASS="$PASSWORD"
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:5672" \
  -e RABBITMQ_DEFAULT_USER=poc -e RABBITMQ_DEFAULT_PASS \
  -e RABBITMQ_DEFAULT_VHOST=sentinel "$IMAGE" >/dev/null
unset RABBITMQ_DEFAULT_PASS
export RABBITMQ_HOST=127.0.0.1 RABBITMQ_PORT="$PORT" RABBITMQ_USERNAME=poc RABBITMQ_USE_TLS=false
export RABBITMQ_PASSWORD="$PASSWORD"
export SENTINEL_DEV_INSECURE_TLS=true   # loopback-only throwaway broker

# Ready means an AMQP login from the host works, not just a port inside the container.
echo "waiting for RabbitMQ ($IMAGE) on 127.0.0.1:${PORT} ..."
ready=""
for _ in $(seq 1 60); do
  if uv run sentinel-declare-topology >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[[ -n "$ready" ]] || { echo "RabbitMQ did not become ready" >&2; exit 1; }

echo "== integration tests"
uv run --package sentinel-analysis-service pytest -m integration analysis/service/tests/test_bus_e2e.py -q

echo "== CLI walk-through: bridge -> analysis -> tap"
uv run sentinel-bridge publish analysis/fixtures/bundles
uv run sentinel-analysis serve --idle-timeout 5
uv run sentinel-tap --drain --queue sentinel.analysed.opencti --idle-timeout 3
echo "== dead letters (expect none)"
uv run sentinel-tap --drain --queue sentinel.incidents.dead --idle-timeout 2
