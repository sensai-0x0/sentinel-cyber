# Wazuh ingestion path (optional)

> Moved from the retired `sentinel_synthetic_enterprise/` starter. The emitter's primary path is
> CloudEvents to RabbitMQ (ADR 0005). This page keeps the alternative of feeding a file through a
> Wazuh agent into OpenSearch, for exercising the production read path. The emitter has no JSONL
> publisher yet. Verify every setting against the pinned Wazuh release before use.

## Recommended first path

Python emitter -> append-only JSON Lines file -> synthetic Wazuh agent -> Wazuh manager
-> OpenSearch -> Sentinel.

Start with one synthetic Wazuh collector agent and 500 simulated endpoint identities in
event payloads. Add separate OS-specific collector agents only when testing platform
collector differences.

## JSONL format

One complete JSON object per line. Append records; do not rewrite the file during a run.
Ensure the Wazuh agent can read the mounted file and that log rotation does not truncate
unread records.

Example Wazuh agent configuration:

```xml
<ossec_config>
  <localfile>
    <location>/var/log/sentinel-sim/events.jsonl</location>
    <log_format>json</log_format>
  </localfile>
</ossec_config>
```

For testing low-alert-frequency detection, retain ordinary source events as well as alerts.
Wazuh JSON archives can be enabled with:

```xml
<global>
  <logall_json>yes</logall_json>
</global>
```

Then enable the Wazuh archives module in the Filebeat configuration used by the deployment.
Verify the exact configuration against the pinned Wazuh release. Archive retention can
consume significant storage; configure index lifecycle and retention before long runs.

## Emitter design rules

- Use one seeded random generator per simulation.
- Use a simulation clock separate from wall-clock time.
- Store both `event_time` and `ingested_at`.
- Derive stable event IDs from simulation ID and sequence number.
- Use an append-only JSONL writer with bounded buffering and explicit flush policy.
- Keep scenario scheduler and normal generators separate.
- Generate benign and malicious narratives through the same event schemas.
- Keep ground truth in a separate directory/store and separate credentials.
- Do not put `scenario_id`, labels, expected detections or attack names in detector-visible
  event fields.
- Support real-time, accelerated and deterministic replay modes.
- Add back-pressure and queue metrics before increasing event rate.
- Keep the source event payload and Wazuh-normalised alert as separate records.

## NATS evolution

Introduce NATS JetStream only when durable independent consumers and replay are needed.
Define an EventPublisher interface first, then implement JSONL, NATS and replay publishers.
Do not bypass Wazuh in the first integration benchmark: the purpose is to exercise the
actual Wazuh collection/decoding/indexing path.

## Important test separation

The evaluator reads ground truth after the run and matches it to detector outputs by event
IDs, entity IDs and time windows. Detection services must not have access to the evaluator
store or its credentials.
