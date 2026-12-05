# Verification gates

A change is done only when `scripts/verify.sh` passes (AGENTS.md). This page lists every gate the
script runs, what each one proves, and how to run one scope or one gate.

## 1. Running it

```bash
scripts/verify.sh          # every gate (same as: scripts/verify.sh all)
scripts/verify.sh rust     # the 3 Rust gates
scripts/verify.sh python   # the 14 Python gates
scripts/verify.sh data     # the 8 data gates
```

The script runs from the repository root. It does not stop at the first failure: it runs every
gate in the scope, prints `ok` or `FAIL` for each, shows the last 40 lines of each failure, and
exits 1 with the list of failed gates. It exits 0 only when every gate in the scope passes.

Tools it needs: `cargo` (with `rustfmt` and `clippy`), `uv`, `python3`, `jq`, `git`, and network
access the first time `ocsf drift` runs (it clones the pinned OCSF release into `.cache/ocsf/`).

## 2. The 25 gates

The "Name" column is exactly what the script prints.

### Rust (scope `rust`)

| # | Name | Command | Proves |
|---|---|---|---|
| 1 | `cargo fmt` | `cargo fmt --all --check` | Every crate is formatted. |
| 2 | `cargo clippy` | `cargo clippy --all-targets --quiet -- -D warnings` | No lint warnings, tests included. `unwrap` and `panic!` are denied outside tests by workspace lints. |
| 3 | `cargo test` | `cargo test --quiet` | Every Rust test. For the data model: `sentinel-core` round-trips and schema-validates every example and reference-scenario line, rejects unknown fields on closed objects, keeps them on open ones, pins deterministic IDs against the Python script, and runs one mutation per integrity code. `sentinel-normalise` reproduces the reference `events.ndjson` byte for byte and never echoes hostile input. `sentinel-bus` matches `schemas/bus-topology.v2.json`. `sentinel-eval` tests `validate` and `score`. |

### Python (scope `python`)

The workspace members are `packages/sentinel-udm`, `threat-intel/connector`, `analysis/agents`
`observability` and `shared/log-normalizer` (built from Rust by maturin).

| # | Name | Command | Proves |
|---|---|---|---|
| 4 | `uv sync` | `uv sync --quiet --all-packages --locked` | `uv.lock` is current and every member installs. |
| 5 | `ruff check` | `uv run --quiet ruff check <members>` | Lint clean. |
| 6 | `ruff format` | `uv run --quiet ruff format --check <members>` | Formatted. |
| 7 | `mypy sentinel-udm` | `uv run --quiet mypy --strict packages/sentinel-udm/src packages/sentinel-udm/tests` | Strict typing of the Python mirror. |
| 8 | `mypy connector` | same, for `threat-intel/connector` | Strict typing of the connector. |
| 9 | `mypy agents` | same, for `analysis/agents` | Strict typing of the agent network. |
| 10 | `mypy observability` | same, for `observability` | Strict typing of the observability store. |
| 11 | `mypy log` | `uv run --quiet mypy --strict shared/log-normalizer/python/sentinel_log shared/log-normalizer/python/tests` | Strict typing of the Python logger. |
| 12 | `pytest udm` | `uv run --quiet --package sentinel-udm pytest -q packages/sentinel-udm` | The Python mirror equals the schema (drift test, with deliberate mutations), round-trips every example and scenario line, agrees on IDs with `scripts/synthetic/udm_ids.py`, trips each integrity code with one mutation, and matches the bus topology. |
| 13 | `pytest cti` | `uv run --quiet --package sentinel-cti pytest -q -m "not integration" threat-intel/connector` | Connector tests, without live OpenCTI. |
| 14 | `pytest analysis` | `uv run --quiet --package sentinel-analysis pytest -q analysis/agents` | Agent-network guardrail tests. |
| 15 | `pytest obs` | `uv run --quiet --package sentinel-obs pytest -q observability` | The observability store: one UUID per org and user, strict schema, every foreign key indexed, nothing crosses organisations, append-only events, monotonic state, and `detail` refuses event content without echoing it. |
| 16 | `pytest log` | `uv run --quiet --package sentinel-log pytest -q shared/log-normalizer/python` | The Python logger through the Rust binding: the shared vectors give the same records as in Rust; `extra`, exceptions and secrets do not leak; lines match `schemas/log/v1`. |
| 17 | `pytest simulator` | `cd simulator && uv run --isolated --no-project` with pytest, pyyaml, pydantic, pydantic-settings, tzdata and jsonschema, then `python -m pytest -q -p no:cacheprovider tests` | Seed and plan secrecy, schedule determinism and bounds, the entry point, and that the envelope of every source validates against `RawRecord`. Run in isolation because the simulator is not a workspace member. |

mypy runs one member at a time because each member has a `tests/conftest.py`, and the module
names would clash.

### Data (scope `data`)

| # | Name | Command | Proves |
|---|---|---|---|
| 18 | `sensitive data` | `python3 -I scripts/check_sensitive.py` | No tracked file has a ground-truth path, legacy ground-truth records, simulator label material (seed, exact scenario times, indicator keys), a secret or key material. The rules are in `data-pipeline-and-datasets.md`, section 4. |
| 19 | `udm validate` | `cargo run -q -p sentinel-eval -- validate schemas/udm/v2/examples siem/incoming threat-intel/incoming` | Every committed canonical-model file conforms to the schema, parses into the Rust types, has correctly derived IDs, and every bundle and scenario is referentially intact (integrity v2). |
| 20 | `ocsf drift` | `scripts/fetch-ocsf.sh` then `python3 -I scripts/check_ocsf_profile.py` | The schema and the data use only real OCSF 1.10.0 classes, attributes and enum values, with correct `type_uid` and `category_uid` arithmetic. |
| 21 | `harness golden` | `jq -c . schemas/udm/v2/examples/incident-bundle.json` into a temporary file, then `cargo run -q -p sentinel-eval -- score --scenarios siem/incoming/synthetic/scenarios --predictions <that file>` | Harness self-test: the golden incident bundle passes every scoring gate against the reference scenario. |
| 22 | `synthetic repro` | Hash `siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft/` and `schemas/udm/v2/examples/`, run `python3 -I scripts/synthetic/reference_scenario.py`, hash again | Regenerating the reference scenario and the examples reproduces the files on disk byte for byte. A hand edit to an example fails here. |
| 23 | `dataset tools` | ruff check, ruff format check and `mypy --strict` on `scripts/data`; `pytest scripts/data/tests`; then `process_dataset.py` over the committed scenarios with `--out` into a temporary directory | The dataset tool is lint-clean, typed and tested, and the committed reference scenario passes through it with nothing rejected. |
| 24 | `data-model vectors` | `python3 -I scripts/data_model/check_vectors.py` | Every `data-model/v1` vector conforms to its source contract. |
| 25 | `data-model mappings` | `uv run --quiet --isolated --no-project --with "pyyaml==6.0.3" -- python -I scripts/data_model/check_mappings.py` | Every mapping path, enum value and caption exists in the pinned OCSF 1.10.0. |

Note: `synthetic repro` rewrites the generated files in place. If it fails, `git diff` shows what
your change did to the generated data.

## 3. Running one gate

Copy the command from the table. For example:

```bash
cargo test --quiet
uv run --quiet --package sentinel-udm pytest -q packages/sentinel-udm
python3 -I scripts/check_sensitive.py
cargo run -q -p sentinel-eval -- validate schemas/udm/v2/examples siem/incoming threat-intel/incoming
scripts/fetch-ocsf.sh && python3 -I scripts/check_ocsf_profile.py
```

## 4. Which gates prove which change

| You changed | Gates that must pass (at least) |
|---|---|
| `schemas/udm/v2/udm.schema.json` | `cargo test`, `pytest udm`, `mypy sentinel-udm`, `udm validate`, `ocsf drift`, `harness golden`, `synthetic repro`, `dataset tools` |
| A Rust mirror type, `ids` or `integrity` | `cargo fmt`, `cargo clippy`, `cargo test`, `udm validate`, `harness golden` |
| The Python mirror | `ruff check`, `ruff format`, `mypy sentinel-udm`, `pytest udm` |
| `crates/sentinel-normalise` | `cargo fmt`, `cargo clippy`, `cargo test` |
| `scripts/synthetic/*` or examples | `synthetic repro`, `udm validate`, `ocsf drift`, `cargo test`, `pytest udm` |
| `schemas/bus-topology.v2.json` | `cargo test`, `pytest udm` (plus a migration plan) |
| `scripts/data/*` | `dataset tools` |
| `data-model/v1/*` | `data-model vectors`, `data-model mappings`, `sensitive data` |
| `observability/*` | `ruff check`, `ruff format`, `mypy observability`, `pytest obs` |
| `shared/log-normalizer/*` or `schemas/log/v1` | `cargo fmt`, `cargo clippy`, `cargo test`, `ruff check`, `ruff format`, `mypy log`, `pytest log` |
| The simulator | `pytest simulator`, `sensitive data` |
| Anything | `sensitive data` |

Run the full `scripts/verify.sh` before you commit regardless.

## 5. What is not gated yet

| Check | State |
|---|---|
| Expected OCSF output per vector | Plan 0006 step B part 2. Today the vectors are checked against their input contracts only. |
| Rust normalisers against `data-model/v1/vectors/` | No test exists yet. Plan 0006 step C. |
| `gen_vectors.py` reproducibility | Not gated. The script is deterministic, but no gate re-runs it. |
| `sentinel-eval validate` on `data-model/v1/vectors/` | Not gated. The vectors would fail its lineage check (`data-model.md`, section 11). |
| Simulator lint and typing | The simulator has its own ruff and mypy config, but `verify.sh` does not run them. It joins the gates when it joins the workspace. |
| Criterion benchmarks | None exist yet. |
| Cross-language integrity parity on one shared fixture | In the backlog (`plans/backlog.md`). Today each side has its own mutation tests. |
