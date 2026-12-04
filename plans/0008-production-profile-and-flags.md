# Plan 0008: Production profile and flag hardening

- Status: **Accepted** (2026-12-04). Nothing is built yet. Approved by contract-guardian and
  security-reviewer after four review rounds. ADR 0015 (Accepted) holds the decisions.
- **Decided by the user:**
  - Scope: a production profile and flag hardening, including stage flags for S1 to S3. Packaging is
    out of scope, and so is Kubernetes: Docker Compose only.
  - Process: ADR and plan, then review, then small commits with tests written first.
- **User decisions on 2026-12-04:**
  1. An unset or empty `SENTINEL_ENV` means `prod`.
  2. A stage that is off by configuration is reported per deployment, not per incident.
  3. `test` requires TLS.
  4. Synthetic publishing needs three keys, the third being `SENTINEL_TEST_OPENCTI_HOSTS`.
  5. Docker Compose only.
  6. Use the LLM variable names from `feat/analysis-bus-poc`. Until then they are reserved.
  7. The registry lives at `schemas/config/v1/`.
  8. The simulator stays outside the uv workspace and takes a path dependency.
  9. `sha2`, after an audit.
- **Round 3 decisions:**
  - the server-side OpenCTI marker is future work;
  - deprecations get two develop→main releases;
  - the origin-stamping trade-off is accepted (ADR §3).
- **Related work in flight** (other sessions; this plan edits none of their files):
  - `feat/local-stack-monitoring`: `deploy/`, per-service AMQP passwords, the egress proxy, and an ADR
    numbered 0011 there that must be renumbered;
  - `feat/analysis-bus-poc`: the analysis `config.py` and the `agents.yaml` edits;
  - plan 0007 P4 and P8.

## Goal
Every service knows its environment, defaults to the strictest one, and refuses an unsafe
combination. In `test` and `prod`:
- secrets come from files;
- ambient overrides are refused;
- only registered flags are read.

Stages S1 to S3 can be switched off, but no switch can silence S0 or a Critical.

## Scope
**In:** ADR 0015 §1 to §9, which cover:
- the profile and the `_FILE` secrets;
- the ambient denylist;
- the registry, its vectors and the gates;
- the stage flags;
- the summary, the hash and the drift metric;
- the two libraries.

The plan also covers:
- adoption by the connector, the simulator, `sentineld` and the analysis agents;
- the `sentinel-log` resource fields;
- the origin-policy runbook.

**Out:**
- Compose files, the egress proxy and alert rules. The packaging session builds them to ADR 0015
  §10.
- Kubernetes.
- An OpenTelemetry exporter.
- The S1 model, the S2 provider client and the S3 jobs (plan 0004).
- A server-side marker on the OpenCTI instance (future work, ADR 0015 §3).
- Renaming existing variables.

## Invariants touched
| # | How it is kept |
|---|---|
| 1 Never drop a Critical | **No flag can switch off a safeguard:** no flag disables S0, the Critical bypass (in `prod`) or forwarding. **Failures stay visible:** off or failing stages fail open, and a refused start loses nothing because input waits on durable queues and the preflight runs before replacement. **Spoofing cannot hide a Critical:** `sentineld` stamps origin in `prod`, so a spoofed `synthetic` cannot keep a Critical out of OpenCTI (C10 test). `origin_policy` dead letters page someone and have a replay runbook. |
| 2 High/Critical only | The registry schema has no field that could change admission. |
| 4 Explains itself | A failing enabled stage, a skipped `TLP:RED` incident and a stamped origin each add a reason. A stage that is off by configuration is reported per deployment. |
| 5 Monotonic | `shadow` is inert, proved byte-identical (C9). S1 and S2 only raise. |
| 7 Hostile content | **Errors and secrets:** findings never carry values, pydantic hides input, secret files are read through one handle, and non-secret URLs carry no credentials. **S2 egress:** the allowlist, the acknowledgement and budgets are required. `TLP:RED` incidents never go to an LLM, and shadow notes are isolated (ADR 0007 row 10). |
| 9 Synthetic stays synthetic | Three keys in `test`. In `prod`: no simulator, no `emit` network, no simulator broker user, no publish grant on `sentinel.raw`, and the AMQP source is refused. Stamping therefore cannot label replayed or test data `production`. |
| 10 Ground truth restricted | `restricted_path` for every service but the simulator. |
| 11 `pycti` == server | Checked at connector startup in `test` and `prod`. |
| 3, 6, 8 | Not touched. The log-schema change is additive. |

## Design summary
ADR 0015 holds the design. The points that tests pin:

- **Evaluation and comparison:** the evaluation order (§6.3), findings sorted by
  (level, code, name, related), and the RFC 8785 hash (§8).
- **Codes:** 22 error codes and 4 warning-only codes (§9).
- **`SENTINEL_LOG`:** one grammar (§6.6).
- **Vectors:** each vector's environment is an ordered list of pairs, so duplicate names can be
  expressed.

**Failure modes:**
| Case | Result |
|---|---|
| Malformed value | Exit 78. |
| A secret file that is a FIFO, `/dev/zero`, a swapped symlink or oversized | `secret_file_unsafe` without blocking. |
| OpenCTI down during the version check | Retry with backoff; the connector stays not ready. |
| Broker down | Unchanged (plan 0007 §5). |
| S1 hash mismatch | Start with S1 unavailable and add a reason. |
| LLM down or over budget | No note. |

## Work breakdown
Each row is one commit. The tests are written first, and `scripts/verify.sh` must be green.

"lead" owns paths outside every maker agent's scope:
- `schemas/config/`;
- `scripts/`;
- the root `pyproject.toml` and `clippy.toml`;
- `simulator/`;
- `.agents/` and `.claude/agents/`;
- `schemas/AGENTS.md`.

| # | Owner | Deliverable (files) | Proving test | Depends on |
|---|---|---|---|---|
| **C0** | lead | **Agent scopes:** `rust-pipeline-engineer.md` gains `crates/sentinel-config`; `opencti-integrator.md` gains `packages/sentinel-config`; `contract-guardian.md` gains `schemas/config/` and `schemas/log/`. **Catalogue:** `schemas/AGENTS.md` lists the config catalogue (registry, vectors, both schemas, bump rules). **Security rule:** `.agents/rules/security.md` gains `SENTINEL_ENV`, `_FILE`, the ambient denylist and the registry. | `verify.sh` green; each rule cites ADR 0015 | ADR 0015 Accepted |
| **C1** | lead | `schemas/config/v1/flags.schema.json` (`registry_version` const 1 and a `$comment` changelog with the bump rules; name-shape exceptions encoded); `flags.json` (the inventory below, the `ambient` denylist, reserved stage and LLM entries); `vectors.schema.json`; `vectors.json` with at least one case per code and per environment, and specifically: non-ASCII and `"`/`\` hash cases; `SENTINEL_ENV` values ` prod`, `Prod` and `production`; duplicate names; casing variants of a prefix; deprecated alias, conflict and old-alone; `TLP:GREEN`; a URL with userinfo; each `requires` truthiness case; an `int` at 2^53 (refused) and at 2^53−1 (accepted); a non-UTF-8 value (`type_error`); a snapshot with the input field `raw_block: false` (`snapshot_incomplete`: an error in `test`, a warning plus the summary field in `dev`), since completeness is a vector input, not host detection; `SENTINEL_LOG` directives `info`, `warn,x=debug`, `warn,x=trace` (refused in `prod`), and `x`, `x=TRACE` and `x=5` (each `type_error`); a RED `OPENCTI_DEFAULT_MARKING` with S2 `shadow` (`requires_unmet`); `OPENCTI_DEFAULT_MARKING` unset for `sentinel-analysis` with S2 `on` in `prod` (`required_missing`, related `SENTINEL_STAGE_S2`, although a registry default exists); `SSLKEYLOGFILE`, `OPENSSL_CONF` and `HTTPS_PROXY` (each `ambient_forbidden`); a `_FILE` path under `restricted_ground_truth` | The schema accepts the registry. Negative fixtures fail it: an S0 flag, an unknown field, a secret with a default, `CONNECTOR_X` without `third_party`, `HTTPS_PROXY` as a flag, a float type, an `int` default outside ±(2^53−1), a non-ASCII logical file name | C0 |
| **C2** | lead | `scripts/config/check_flags.py` and `gen_flags_doc.py`, run with `uv run` and `jsonschema` (like `check_rules.py`); `docs/reference/flags.md` (generated); a `flags` step in `verify.sh data` | `scripts/config/tests`: an unregistered literal fails; an unused `active` entry fails; a reserved entry that is read fails; a stale doc fails; vectors that do not match their schema fail; the tree passes | C1 |
| **C3** | rust-pipeline-engineer | `crates/sentinel-config`: the snapshot (`vars_os`, duplicates detected); the embedded registry; evaluation per §6.3; the secret reader (`O_NONBLOCK` open, `fstat`, owner and mode, at most 64 KiB + 1); the ambient scan; the summary, RFC 8785 serialisation over typed structs and `BTreeMap`s (never `serde_json::Value`), and the SHA-256 hash (`sha2`, RustCrypto, after `cargo audit` and `cargo tree -i sha2`, with the reason in the commit); the strict `SENTINEL_LOG` grammar (ADR §6.6), checked before any value reaches `tracing`; the ADR 0015 Amendment 1 fields and the `{flag, source: file}` form; registry overlays (`registry_extra`) only under `cfg(test)` or a test-only feature, never in a service build | `tests/vectors.rs` passes every vector, findings in order. A marker proptest: no finding or `Debug` output holds an input value. FIFO, `/dev/zero`, symlink-swap, oversize, `0644` and foreign-owner secret files are refused without hanging (with a timeout guard) | C1 |
| **C4** | opencti-integrator | `packages/sentinel-config`: the same API; snapshot from `/proc/self/environ`, carrying `raw_block`. If the block cannot be read, that is `snapshot_incomplete`: an error in `test` and `prod`; in `dev` a warning, plus `snapshot.raw_block: false` in the startup summary. CI runs on Linux. Non-UTF-8 values are a `type_error`; a pydantic source with `case_sensitive=True`, `hide_input_in_errors=True` and `settings_customise_sources` limited to the snapshot; the `python -m sentinel_config check` CLI; package data; the ADR 0015 Amendment 1 fields and the `{flag, source: file}` form; registry overlays (`registry_extra`) only through a private API that tests use | `tests/test_vectors.py`: the same vectors, findings, summaries and hashes. The package data is byte-equal to the schema. Marker tests for pydantic errors and for URLs with userinfo or a query. The secret-file cases from C3 | C1 |
| **C5** | lead | Bans. Ruff `TID251` (root and `simulator/pyproject.toml`) on `os.environ`, `os.environb`, `os.getenv`, `os.getenvb`, `os.putenv`, `os.unsetenv` and `posix.environ`. `clippy.toml` `disallowed-methods` on `std::env::{var, var_os, vars, vars_os, set_var, remove_var}` and `disallowed-macros` on `env!` and `option_env!`. Exemptions only for the two libraries, for the named `legacy-log-init` exemption (`sentinel_log::init()` and `configure()`, ADR §6.5), and for tests that are named and labelled | Planted fixtures fail ruff and clippy, including `from os import environ`; the tree passes | C3, C4 |
| **C6** | rust-pipeline-engineer | **Log schema:** `schemas/log/v1/log-record.schema.json` gains the optional `deployment.environment.name` (enum) and `sentinel.config.hash` (`^[0-9a-f]{64}$`), a changelog entry, and a corrected `$comment` that names both resource producers. **Rust:** `Resource` (`record.rs`) gains an optional builder (`with_environment`, `with_config_hash`), and a new `init_with(resource, filter)` takes the filter from `sentinel-config`. `init()` stays unchanged: it still reads `SENTINEL_LOG` (`lib.rs:61`) under the `legacy-log-init` exemption, deprecated with the two-release window. **Python:** a new `configure_with(resource, filter)` beside an unchanged `configure()` (`handler.py:299–321`, same exemption and deprecation). The static fallback (`handler.py:232`) carries the same fields. `init_with` and `configure_with` accept only filters that `sentinel-config` has already validated against the strict grammar of ADR §6.6 (lowercase level names; every target directive has `=level`; no numeric levels). Python maps each directive to a logger. **Vectors:** resource cases in `vectors/normalise.json`, and filter-grammar cases on both sides | `tests/schema.rs` accepts both fields and refuses bad values. The Rust and Python vector suites pass, grammar included. The fallback line is schema-valid with both fields. `init()` and `configure()` behave as today in `dev`, and a service startup test in `test` fails if either is called | C3 |
| **C7** | opencti-integrator | **Connector** via `sentinel_config`: every alias in full. **Removal order:** the local stack confirms it no longer needs `.env`, then this commit drops `env_file`, `extra="ignore"` and case-insensitive matching. **`prod` rules:** the TLP floor and the `pycti` version check. **Synthetic:** the three-key rule. **Dead letters:** an `origin_policy` dead letter with an alerting metric. **HTTP clients:** `trust_env=False` where the library allows it. **Gate:** every settings field has a literal `validation_alias`, and the `legacy-settings-prefix-connector` exemption leaves `flags.json` (ADR 0015 Amendment 1) | `test_admission.py` passes with a `SENTINEL_ENV` fixture. New tests refuse, in `prod`: the dev flag, `OPENCTI_ALLOW_SYNTHETIC`, a plain `RABBITMQ_PASSWORD`, `TLP:GREEN`, `opencti_url` in lower case, and `REQUESTS_CA_BUNDLE`. Synthetic in `test` is refused when the host is unlisted and published when it is listed. The auditing-`os.environ` test sees no access outside the library | C4, C5; the local stack off `.env` |
| **C8** | lead | **Simulator:** refuses `prod` (unset included). The seed and AMQP URL come through `sentinel_config`, and `_FILE` is accepted. A path dependency on `packages/sentinel-config`. **Gate:** the `legacy-settings-prefix-simulator` exemption leaves `flags.json` (ADR 0015 Amendment 1) | Running `main` with no `SENTINEL_ENV` exits 78. The `load(environ=…)` tests are unchanged. The seed is never in a finding, `_FILE` included. The auditing-environ test passes | C4, C5 |
| **C9** | rust-pipeline-engineer | **`SENTINEL_STAGE_S1`:** `off` uses `NoS1`; `shadow` records metrics only; `on` needs the model path and SHA-256, and a mismatch makes S1 unavailable with a reason. **Gauge:** `sentinel_stage_enabled` | A proptest shows bundles are byte-identical under `off` and `shadow`. With a scorer that sleeps 1 s in `shadow`, the provisional Critical publish lands in the same epoch as in `off` (no bypass latency). A bad hash gives the S0 severity plus the reason | plan 0007 P4, C3 |
| **C10** | rust-pipeline-engineer | **`sentineld`** (within plan 0007 P8). **Config:** through `sentinel-config`. **`prod` rules:** `workers`, bypass on, signal log `0700`, the OpenSearch source only (the `sentinel.raw` AMQP source is refused), origin stamping with a reason and a metric. **`sentinel-ingest`:** `allow_insecure_http` is derived from the profile. **Startup:** `check-config`, `sentinel_config_info`, `sentinel_log::init_with` | `sentinel-ingest` refuses plain HTTP to loopback in `test` and `prod` (allowed today, `lib.rs:7,79`) and allows it only with the dev flag in `dev`. A record claiming `synthetic` in `prod` gives a `production` incident with the reason, and a Critical among such records is published. Configuring an AMQP source in `prod` refuses start. `check-config` exits 78 and echoes no value | plan 0007 P8, C3, C6 |
| **C11** | opencti-integrator | **Analysis agents,** after `feat/analysis-bus-poc` merges. **Names:** the reserved LLM entries are renamed to that branch's names and made `active`. **`SENTINEL_STAGE_S2`:** `off` takes the existing path; `shadow` stores notes only in the evaluation store. **`TLP:RED`:** skipped, with a reason. **Prerequisites:** the allowlist, `SENTINEL_LLM_DATA_EGRESS_ACK`, a `_FILE` credential, a pinned model, `budgets`, and an explicitly given default marking that is not RED (the registry default does not count). **Proxy:** `SENTINEL_LLM_PROXY_URL`, passed explicitly to the SDK; `HTTPS_PROXY` stays denied | In `prod`, S2 `on` without budgets, without the acknowledgement or without the proxy URL refuses start, and so does a RED `OPENCTI_DEFAULT_MARKING` with S2 `shadow`, or an unset one with S2 `on` (`required_missing`). A proxy URL with userinfo or an unlisted host is refused. The SDK client is built with the proxy argument and no environment trust. Shadow publishes no note, and a later analysis never sees a shadow note. A `TLP:RED` incident never reaches the provider stub. An unlisted egress host is refused | C4, analysis-bus-poc |
| **C12** | architect | `docs/runbooks/origin-policy.md` (triage, fix, replay of `origin_policy` dead letters); `docs/architecture.md` (configuration); this plan's Status; ADR 0015's status | Docs describe only what is built | each phase |

**Parallelism:**
- C3 and C4 run in parallel after C1.
- C7 and C8 follow C5.
- C9 and C10 wait for plan 0007.
- C11 waits for `feat/analysis-bus-poc`.

**Packaging hand-off** (not a phase here). The local-stack session adopts ADR 0015 §10, including the single Compose
variable for `OPENCTI_DEFAULT_MARKING`, and owns the alert rules: `origin_policy` paging and config-hash drift. When `deploy/` lands, the lead extends
C2's gate to Compose `environment:` keys.

### Inventory for C1 (names only; verified in code on 2026-12-04)
| Owner | Names |
|---|---|
| connector, analysis | `OPENCTI_DEFAULT_MARKING` (the effective default marking). For `sentinel-analysis` in `test` and `prod` with S2 not `off`, it must be given explicitly (`{flag, explicit: true}`; the registry default does not count). Packaging feeds both services from one Compose variable (ADR §10). |
| connector | `OPENCTI_URL`, `OPENCTI_TOKEN` (secret), `OPENCTI_SSL_VERIFY`, `OPENCTI_ALLOW_SYNTHETIC`, `OPENCTI_MAX_MESSAGE_BYTES`, `SENTINEL_TEST_OPENCTI_HOSTS` (new); the `pycti` names the deployment sets (`read_by: third_party`) |
| connector, `sentineld` | `RABBITMQ_HOST`, `RABBITMQ_PORT`, `RABBITMQ_USERNAME`, `RABBITMQ_PASSWORD` (secret), `RABBITMQ_USE_TLS`, `RABBITMQ_CA_CERT` |
| `sentineld` | `OPENSEARCH_URL`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD` (secret), `OPENSEARCH_CA_CERT`, `OPENSEARCH_TLS_VERIFY` |
| all | `SENTINEL_ENV`, `SENTINEL_DEV_INSECURE_TLS`, `SENTINEL_LOG` |
| simulator | `SENTINEL_SIM_SEED` (secret), `SENTINEL_EMITTER_AMQP_URL` (secret), `SENTINEL_EMITTER_EXCHANGE`, `SENTINEL_EMITTER_CONFIRM_TIMEOUT_SECONDS`, `SENTINEL_EMITTER_MAX_RETRIES`; `SENTINEL_SIM_SPEED` when its branch merges |
| harness | `SENTINEL_INGEST_TEST_TARGET` |
| stages (reserved until wired) | `SENTINEL_STAGE_S1`, `SENTINEL_STAGE_S2`, `SENTINEL_STAGE_S3`, `SENTINEL_S1_MODEL_PATH`, `SENTINEL_S1_MODEL_SHA256`, `SENTINEL_LLM_EGRESS_ALLOWLIST`, `SENTINEL_LLM_DATA_EGRESS_ACK`, and provisional `SENTINEL_LLM_API_KEY` (secret) and `SENTINEL_LLM_MODEL`, which C11 renames |
| analysis | `SENTINEL_LLM_PROXY_URL` (reserved; `url`, no userinfo, host on the fixed allowlist, required when S2 is not `off`). `HTTPS_PROXY` is on the ambient denylist with no exception. |

## Review gates
| Phase | contract-guardian | detection-auditor | security-reviewer |
|---|---|---|---|
| C0, C1 | yes: registry and vectors schemas, bump rules, catalogue entry | — | yes: every `test`/`prod` rule, the ambient list, secret marking |
| C2, C5 | yes: gate validation | — | yes: the bans cannot be bypassed; their limits are stated |
| C3, C4 | yes: parity, ordering, hash canonicalisation | — | yes: redaction, the secret reader, duplicates, pydantic sources |
| C6 | yes: additive log schema, both producers | — | — |
| C7, C8 | — | — | yes: three keys, TLS, seed, ambient |
| C9, C10 | — | yes: `off`/`shadow` identity; Critical recall with stamping and S1 off | yes: origin stamping, loopback refusal |
| C11 | — | yes: S2 shadow inert | yes: egress, acknowledgement, `TLP:RED`, ADR 0007 rows 10 and 12 |
| C12 | — | — | yes: the runbook replays without bypassing admission |

## Gates (every phase)
- `scripts/verify.sh` (all) is green in CI (`.github/workflows/verify.yml`), with the `flags` step
  from C2 on.
- **Dependencies:**
  - Every new dependency needs `cargo audit` or `pip-audit` and a reason in the commit message.
  - The libraries use the workspace's `serde`, `serde_json` and `thiserror`, plus pydantic and
    pydantic-settings, which the connector already uses.
  - The one new crate is `sha2` (RustCrypto, C3).
- `scripts/check_sensitive.py` stays green. Vectors use placeholder values only.

## Open questions
None open. Recorded for later:
- **Server-side OpenCTI instance marker:** future work (user, 2026-12-04).
- **Deprecation window:** two develop→main releases (user, 2026-12-04). The fixed allowlist of
  egress-proxy hosts for `SENTINEL_LLM_PROXY_URL` is written into C1 from the packaging session's
  proxy service name.

## Status
Accepted, 2026-12-04, with ADR 0015. contract-guardian and security-reviewer approved after four
rounds. No phase has started; C0 is next.

Carried into C1 (contract-guardian, LOW): state whether a deprecated alias or a `<NAME>_FILE` counts
as present in the snapshot for `requires {flag, explicit: true}`, with one vector for each case.
`schemas/AGENTS.md` gains its catalogue entry in C0, once the registry exists.
