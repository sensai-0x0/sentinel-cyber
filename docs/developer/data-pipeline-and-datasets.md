# Synthetic data, datasets and label protection

This page covers where Sentinel's test data comes from, how a dataset is cleaned before anyone
else sees it, and how label material is kept out of git.

Decisions and rules: ADR 0005 (topology, restricted ground truth), `simulator/AGENTS.md`,
`.agents/rules/simulator.md`, `.agents/rules/data.md`, `.agents/rules/security.md` ("Labels are
secrets too"). Design of the emitter: `docs/developer/emitter-structure.md` (see the note in section 2).

## 1. Where data comes from

| Source of data | Where | State | Labels |
|---|---|---|---|
| The reference scenario | `siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/`, written by `scripts/synthetic/reference_scenario.py` | Built, committed, reproducible byte for byte | Committed on purpose: it is the harness's public fixture. |
| Canonical-model examples | `schemas/udm/v2/examples/`, written by the same generator and `scripts/synthetic/class_examples.py` | Built, committed | `scenario.json` is the reference ground truth. |
| Normalisation vectors | `data-model/v1/vectors/`, written by `scripts/data_model/gen_vectors.py` | Built, committed | None. A public test seed, no planted scenarios. |
| Simulator runs | `simulator/` (the emitter) | `emit` is **not built** | Secret. Written only to the restricted volume. |

The committed reference scenarios are the only labels in git (`siem/AGENTS.md`). Agents under
evaluation must not be given them as input.

## 2. The simulator (the emitter)

The simulator plays the organisation being monitored. It is one emitter with one config and one
entry point. It is a separate uv project (`simulator/pyproject.toml`), not a member of the root
workspace.

| Path | What |
|---|---|
| `emitter/main.py` | Entry point `sentinel-emitter` (or `python -m emitter`). Emits benign telemetry as CloudEvents. |
| `emitter/publishers/` | Where records go: NDJSON (`jsonl`) or RabbitMQ `sentinel.raw` (`rabbitmq`). |
| `emitter/config.py` | Typed settings from `config/*.yaml` and the environment. Frozen models; unknown keys fail. |
| `emitter/world/` | The organisation: employees, endpoints, applications, resources. Built from the seed. |
| `emitter/generators/` | Source-native telemetry: `authentication`, `endpoint`, `network`, `database`, `cloud`, `business`. |
| `emitter/clock/` | The simulation clock. Generators never read the wall clock. |
| `emitter/schedule.py` | Draws the secret scenario plan from the seed. |
| `emitter/envelope.py` | Wraps a native record in a CloudEvents `RawRecord`. |
| `emitter/ids.py`, `emitter/rng.py` | Deterministic IDs; seeded random streams (`derive`). |
| `config/generation.yaml`, `organisation.yaml`, `scenarios.yaml` | The only configuration. Public. |
| `tests/` | Seed and plan secrecy, determinism, the entry point, generators, the envelope schema, ID parity, and an opt-in RabbitMQ test. |

The command (`simulator/README.md` has the full set of flags):

| Command | State | What it does |
|---|---|---|
| `sentinel-emitter --days N --output PATH` | Built | Emits N simulated days of benign telemetry as NDJSON (stdout by default). |
| `sentinel-emitter --broker` | Built | Publishes the same CloudEvents to `sentinel.raw` on RabbitMQ (`SENTINEL_EMITTER_AMQP_URL`). |
| Scenarios and ground truth | **Not built** | The scenario emitters and the restricted ground-truth writer are still to come. The command says so at startup and never writes labels. |

`docs/developer/emitter-structure.md` describes the layout "as specified" (`app/`, `scenarios/`,
`ground_truth/`, `publishers/`). The code uses `emitter/`, and the scenario and ground-truth
parts do not exist yet. Use `simulator/AGENTS.md` for the current layout.

### The seed and the schedule

The seed is label material: with it and the committed config, anyone can rebuild the ground truth.

- It comes only from the environment variable `SENTINEL_SIM_SEED`: a 64-bit integer drawn with
  Python's `secrets` module. It must be at least 2^32, so it cannot be guessed by enumerating small
  integers. Keep it in your secret store.
- It is a `SecretStr`, hidden from `repr()` and from model dumps. Errors about it never echo it.
- Never pass it on a command line, put it in a tracked file, or put it in `.env.example`.

`config/scenarios.yaml` is the public scenario catalogue. It names each scenario and gives only a
day range and a local time window, each at least two days and two hours wide. `schedule.resolve`
draws each scenario's exact start inside its window, in the organisation's home time zone,
converted to UTC, and draws the malicious indicator. The result, `ScenarioPlan`, is label
material: it may be written only to the restricted ground-truth volume. Same seed and config give
the same plan (tested).

A dataset whose seed or labels were ever committed is retired. Regenerate it with a new seed.

### The envelope

`envelope.build()` produces the `RawRecord` the emitter will publish:

| Attribute | Value |
|---|---|
| `id` | `log_id(index, document_id)`, with `index` = `logs-<source type>-<YYYY.MM.DD>` (UTC date) and `document_id` = `<simulation id>-<12-digit sequence>` |
| `source` | `/sentinel/simulator/<simulation id>/<source type>` |
| `type` | `com.github.sensai-0x0.sentinel.raw.<source type>.v2` |
| `time` | RFC 3339 UTC with milliseconds and `Z`. A naive `datetime` is refused. |
| `subject` | The record's subject: a host, a UPN or a database host |
| `datacontenttype` | `application/json` |
| `sentinelorigin` | `synthetic` |
| `sentinelsourcetype` | The source type |
| `traceparent` | `00-<trace_id(id)>-<span_id(id)>-01`, deterministic |
| `data` | The source-native record |

The routing key is `raw.<source type>`. Two known differences from the canonical model:

- `subject` is not `<index>/<document id>`, so `sentinel-eval validate` would reject these records'
  lineage (see `data-model.md`, section 11).
- `envelope.CONTENT_TYPE` is `application/cloudevents+json`; the bus topology says
  `application/cloudevents+json; charset=utf-8`. Nothing publishes yet, so nothing fails.

## 3. Processing a dataset before it leaves (`scripts/data/process_dataset.py`)

Any dataset passed to the pipeline, a replay or another team goes through this tool first. It
does three things.

### 3.1 Redact

Label material is removed. Telemetry is kept as it is.

| What | Rule |
|---|---|
| Ground-truth documents | A `Scenario` (has `expected_incidents` or `benign_refs`, or an `scn--` ID) is dropped whole. |
| Label keys | A fixed set of keys (`scenario`, `scenario_id`, `ground_truth`, `expected_incidents`, `benign_refs`, `is_malicious`, `planted_indicator`, `malicious_indicator`, `red_team`, …) is removed wherever it appears. Keys are compared lower-cased, with `-` read as `_`. |
| Envelope extensions | Any `sentinel*` extension other than `sentinelorigin` and `sentinelsourcetype` is removed, and so are envelope-level `label` / `labels`. Inside `data`, `labels` is telemetry (cloud tags) and stays. |
| OCSF `metadata.labels` | Entries like `scenario:…`, `ground_truth=…`, `expected:…`, `planted:…`, `malicious:…`, `benign:…`, `verdict:…` are removed. `origin:…` stays. |
| Values | A string containing an `scn--` ID, or a scenario name from the public catalogue (`simulator/config/scenarios.yaml`), becomes `[redacted]`. |

### 3.2 Normalise time

| Timestamp | Rule |
|---|---|
| CloudEvents `time`, OCSF `time_dt` (Sentinel-owned) | Converted to RFC 3339 UTC with `Z`, at most 6 fraction digits. An offset is converted (`fixed` in the report). A timestamp with no zone, or a malformed one, rejects the record. Never guessed. |
| OCSF `time` vs `time_dt` | Must be the same instant, or the record is rejected. |
| Timestamps inside `data` (source-native) | Left as the source wrote them: normalisation is the code under test. Any that are not RFC 3339 UTC are reported (`data-time-no-zone`, `data-time-offset`, `data-time-nonstandard`) so each normaliser's conversion can be checked. |

### 3.3 Check the base

| Record kind | Checked against |
|---|---|
| Raw (`specversion`) | Canonical `RawRecord`. `sentinelsourcetype` present and equal to the `type` segment. Unknown extension names reported. `data` checked against `data-model/v1/sources/<source>.schema.json`: an `inconsistency` by default, an `error` with `--strict`. |
| Event (`class_uid`) | Canonical `ocsf.Event`. `type_uid` = `class_uid * 100 + activity_id`; `category_uid` = `(class_uid mod 100000) / 1000`. |
| Entity (`ent--`), STIX indicator | Canonical `Entity`, `stix.Indicator`. |
| Anything else | Rejected as `record-unknown-kind`. |

A line over 4 MiB (the normaliser's record limit) is rejected as `record-oversized`. A line that is
not a JSON object is rejected.

### 3.4 The report

Every run writes `reports/data/schema-inconsistency-<UTC time>.md` (or `--report-dir`). It holds
codes, counts, field paths and line numbers only, never a field value: event content is hostile
and may carry labels. Unsafe key names print as `?`. Severities: `error` (record not written),
`inconsistency` (written, needs a decision), `fixed` (the tool corrected a timestamp).

### 3.5 Usage

From the tool's docstring:

```bash
uv run python scripts/data/process_dataset.py INPUT... [--out DIR] [--report-dir DIR] [--strict]
```

| Option | Effect |
|---|---|
| no `--out` | Check only. Exit 1 if any record is rejected or any label material is found. |
| `--out DIR` | Write redacted, UTC-normalised records as NDJSON. Exit 1 if any record is rejected. `--out` may not be an input directory. |
| `--strict` | A source-contract failure in `data` rejects the record. |

Inputs are `.ndjson`, `.jsonl` or `.json` files, or directories of them. The tool refuses any path
containing `ground_truth` or `groundtruth` (any case, `-` or `_`), including `--out`. Exit status:
0 clean, 1 rejected or labels left, 2 usage error.

The `dataset tools` gate runs the tool's own tests, then runs it over the committed scenarios with
`--out` and expects nothing rejected (`verification.md`).

## 4. Keeping labels and secrets out of git (`scripts/check_sensitive.py`)

The check names the file, the line and the rule. It never prints the matched text, because echoing
a secret into a log would be a second leak. A file it cannot read, or one over 16 MiB, is a finding,
not a silent skip.

| Rule | What it refuses |
|---|---|
| Ground-truth paths | Any directory whose name contains "groundtruth" in any spelling, and such file names (except `*.schema.json` and code files). |
| Local config, env files, key files | `*.local.{yaml,json,toml,env}`; `.env` and `*.env` (not `.env.example`); private keys, keystores and credential files. |
| Secret patterns | Private-key blocks, cloud and service tokens of well-known shapes, `scheme://user:password@host`, and `*TOKEN`, `*PASS`, `*SECRET`, `*API_KEY` assignments whose value is not a placeholder. |
| Simulator seed | `SENTINEL_SIM_SEED=<digits>` anywhere. |
| Simulator config | A `seed:` or `malicious_indicator:` key in any `simulator/**/*.yaml`, comments included; a `day:` or `at:` key in `simulator/config/*.yaml` (exact times). |
| Manifests | A `*manifest*.json` with a `seed`, `scenario…` or `ground_truth…` key. |
| Legacy ground truth | A JSON/NDJSON file carrying all of `"scenario_ref"`, `"label"` and `"event_ids"`. |

`.env.example` is skipped for content rules (agents may not read it); a human reviews it.

Where it runs:

| Where | Mode | When |
|---|---|---|
| `scripts/verify.sh data` (gate `sensitive data`) | every tracked file | every verify run |
| `scripts/git-hooks/pre-commit` | `--staged`: the exact index | every commit |
| `scripts/git-hooks/pre-push` | `--push`: every blob in every commit not yet on a remote | every push. A secret committed and then deleted is still found. |
| `.claude/hooks/guard-sensitive.sh` | `--pending` before `git commit`; `--push` before `git push` | Claude Code sessions. It also refuses `git commit --no-verify`, `git add -f`, and commits while the repo's git hooks are off. |

Enable the git hooks once per clone:

```bash
git config core.hooksPath scripts/git-hooks
```

Never bypass the check. If it fires, remove the material from the commit. A secret that was
pushed must be rotated.

## 5. Where data lives

| Path | In git | Content |
|---|---|---|
| `siem/incoming/synthetic/` | yes | Committed synthetic scenarios (labelled, for the harness). |
| `siem/incoming/*`, `siem/processed/*`, `threat-intel/incoming/*`, `threat-intel/processed/*` | no (except READMEs and `synthetic/`) | Local data. Real SIEM exports and real intel never enter git. |
| `simulator/data/restricted_ground_truth/` (any `restricted_ground_truth/` or `ground_truth_restricted/` is git-ignored) | no | Simulator ground truth. Mounted only into the simulator (write) and the harness (read). |
| `reports/data/` | not git-ignored | Dataset reports and their README. |
| `.cache/` | no | Pinned external definitions (OCSF, ATT&CK, ATLAS). |
