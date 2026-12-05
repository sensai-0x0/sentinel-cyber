# sentinel-amqp

Sentinel's RabbitMQ edge in Python (ADR 0005, `schemas/bus-topology.v2.json`).

| Module | What |
|---|---|
| `settings` | The registered `RABBITMQ_*` flags (password or `_FILE`, CA certificate). TLS unless `SENTINEL_DEV_INSECURE_TLS=true` and a local host. |
| `publisher` | `ConfirmPublisher`: publisher confirms, `mandatory`, persistent, `message_id`, topology headers. |
| `consumer` | `consume()`: prefetch, manual settle (`ack`, `reject` to the stage DLX, `requeue`), SIGTERM stop. |
| `topology` | `declare_topology()` from `sentinel_udm.bus`. Dev and tests only; a deployment loads definitions. |
| `bridge` | `sentinel-bridge publish`: validated incident bundles onto `sentinel.incidents`. Stands in for the Rust correlator (plan 0007 P4–P6b) until it exists. |
| `tap` | `sentinel-tap`: drains a queue and prints one content-free summary line per message. |

Log lines carry IDs, routing keys, outcomes and error *types*, never message content.
