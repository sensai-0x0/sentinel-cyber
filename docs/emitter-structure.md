# Emitter (simulator) structure

The simulator plays the role of the organisation being monitored. It generates realistic
synthetic telemetry (logs and internal events), plants attack scenarios (obvious and subtle),
and writes the ground truth that the harness grades against. It is the **emitter**: it publishes
onto the Docker network, where RabbitMQ delivers the events to the Rust normaliser.

## Directory structure (as specified)

> **Target layout, not the current code.** The code lives in `simulator/emitter/` (not `app/`):
> `config.py`, `world/`, `generators/`, `clock/`, `schedule.py`, `envelope.py`, `ids.py`, `rng.py` and
> `main.py` (commands `check` and `emit`; `emit` is not built). The `scenarios/`, `ground_truth/` and
> `publishers/` parts below are not built yet. `simulator/README.md` describes what exists.

```
simulator/
├── app/
│   ├── main.py
│   ├── config.py
│   │
│   ├── world/
│   │   ├── organisation.py
│   │   ├── employees.py
│   │   ├── endpoints.py
│   │   ├── applications.py
│   │   └── resources.py
│   │
│   ├── generators/
│   │   ├── authentication.py
│   │   ├── endpoint.py
│   │   ├── network.py
│   │   ├── database.py
│   │   ├── cloud.py
│   │   └── business.py
│   │
│   ├── scenarios/
│   │   ├── scheduler.py
│   │   ├── obvious/
│   │   └── subtle/
│   │
│   ├── ground_truth/
│   │   └── writer.py
│   │
│   ├── clock/
│   │   └── simulation_clock.py
│   │
│   └── publishers/
│       ├── jsonl.py
│       └── nats.py
│
├── config/
│   ├── organisation.yaml
│   ├── generation.yaml
│   └── scenarios.yaml
│
├── data/
│   ├── synthetic/
│   └── restricted_ground_truth/
│
├── tests/
└── pyproject.toml
```

## What each part is for

| Path | Responsibility |
|---|---|
| `app/main.py` | Entry point: load config, build the world, start the clock, run generators and the scenario scheduler, fan out to publishers |
| `app/config.py` | Typed settings (Pydantic) from `config/*.yaml` + environment (broker URL, credentials) |
| `app/world/` | The simulated organisation: people, devices, applications and resources. Deterministic from a seed, so a world can be rebuilt exactly |
| `app/generators/` | Benign background telemetry per domain, driven by the world and the clock (work hours, batch jobs, travel) |
| `app/scenarios/scheduler.py` | Places attack scenarios into the timeline |
| `app/scenarios/obvious/` | Loud, textbook attacks: detection should be near-certain |
| `app/scenarios/subtle/` | Low-and-slow, living-off-the-land, split across entities or time: the hard cases |
| `app/ground_truth/writer.py` | Writes UDM `Scenario` ground truth for every planted attack, **only** to `data/restricted_ground_truth/` |
| `app/clock/simulation_clock.py` | Simulated time (accelerated, paused, or replayed); every generator reads time from here, never from the wall clock |
| `app/publishers/jsonl.py` | Writes NDJSON to `data/synthetic/` for offline runs and replay |
| `app/publishers/nats.py` | Live publisher onto the message bus (see note 1) |
| `config/organisation.yaml` | Size and shape of the organisation (departments, headcount, device mix, criticality tiers) |
| `config/generation.yaml` | Event rates, diurnal patterns, noise levels. **Not** the seed: it is secret and comes from `SENTINEL_SIM_SEED` |
| `config/scenarios.yaml` | Which scenarios run and the day range and time window each may fall in. The exact times and the malicious indicator are drawn from the seed (`emitter/schedule.py`) |
| `data/synthetic/` | Emitted telemetry (git-ignored except small committed samples) |
| `data/restricted_ground_truth/` | Labels. Readable by the harness only, **never** by the analysis agents (see note 2) |

## Notes and recommended adjustments

1. **`nats.py` → `rabbitmq.py`.** ADR 0002 chose RabbitMQ as the only broker: OpenCTI already
   needs it, and the agent instructions say RabbitMQ delivers the events. Running NATS as well would
   be a second broker to operate for no gain. Recommendation: replace `publishers/nats.py` with
   `publishers/rabbitmq.py`, publishing CloudEvents (AMQP binding) to the `sentinel.raw` exchange
   with routing key `raw.<source_type>`. Keep `jsonl.py` for offline and replay.
2. **Restricted ground truth is the right call, and it needs enforcing.** If an agent being evaluated
   can read the labels, its scores are meaningless (label leakage). Enforce it in three places:
   the directory is mounted only into the simulator (read-write) and the harness (read-only)
   containers; `.claude/settings.json` denies reads of `**/restricted_ground_truth/**` to analysis
   agents; the analysis containers never get the volume at all; and a test in the agent-network
   package fails if its code references ground-truth paths or the `Scenario` type.
3. **Publish the canonical raw envelope, not a bespoke format.** Each message is a CloudEvents 1.0
   event whose `data` is the source-native log record (Sysmon, Windows Security, CloudTrail,
   database audit, …), the same shape the real SIEM would hold. Normalisation into the canonical
   model (OCSF) is the Rust normaliser's job. Generating already-normalised records would skip
   the code under test.
4. **Optionally also feed OpenSearch.** Production input is OpenSearch, not the bus. An
   `opensearch.py` publisher (bulk API) lets integration tests exercise the real point-in-time
   ingest path as well as the fast bus path.
5. **Determinism.** One seed drives the world, generators and scheduler, and all IDs use
   `udm_ids` (UUIDv5), so a run can be reproduced exactly and diffed. The seed is label material:
   with it and the committed config anyone can rebuild the ground truth. So it comes from
   `SENTINEL_SIM_SEED` (64-bit, drawn with `secrets`) and never appears in a tracked file, and the
   committed scenario config holds windows, not times. `scripts/check_sensitive.py` enforces this
   in `verify.sh`, a Claude hook and the git pre-commit hook.
6. **`tests/`** should include: world determinism (same seed gives byte-identical output), every
   emitted record validates against the canonical schemas, and every ground-truth reference resolves
   to an emitted record.
