# ADR 0015: Production profile and runtime flags: one environment switch, one flag registry, secrets from files

- Status: Accepted, 2026-12-04. Approved by contract-guardian and security-reviewer after four review
  rounds, with the user's decisions recorded below. Numbered 0013 while in review; renumbered at merge.
  Amended once (Amendment 1, 2026-12-04) after the plan 0008 C1/C2 review.
- Date: 2026-12-04
- Context docs: ADR 0002, 0005, 0007, 0008, 0009 and 0010; plan 0007 §6.2 (`sentineld` config);
  `.agents/rules/wire-contract.md`; `plans/0008-production-profile-and-flags.md` (the work).
- Scope: configuration and flags only.
  - Packaging (Dockerfiles, Docker Compose) is built elsewhere and follows §10.
  - Kubernetes is out of scope, though `_FILE` works there unchanged.
  - The local-stack ADR on `feat/local-stack-monitoring` (numbered 0013 there; it takes
    0014) conforms to this ADR.
  - Nothing here is built yet.

## Context
- **Nothing says "this is production", and each service has its own conventions.**
  - The connector reads `OPENCTI_*` and `RABBITMQ_*` through pydantic-settings, which matches names
    case-insensitively, reads `.env` and ignores unknown names.
  - The simulator reads `SENTINEL_EMITTER_*` and `SENTINEL_SIM_SEED`.
  - `sentineld` will read `RABBITMQ_*`, `OPENSEARCH_*` and `SENTINEL_LOG`.
  - `feat/analysis-bus-poc` adds LLM settings.
- **Dev escape hatches are guarded only locally:** `SENTINEL_DEV_INSECURE_TLS`,
  `OPENCTI_ALLOW_SYNTHETIC`, and `sentinel-ingest`'s `allow_insecure_http`, which today allows plain
  HTTP to loopback. Nothing stops them in production.
- **Secrets are plain environment variables,** visible to `docker inspect`, `/proc/<pid>/environ` and
  child processes.
- **Libraries read ambient variables** (CA bundles, proxies, SDK keys, log levels) that no lint of our
  code can see.
- **Stages S1 to S3 (ADR 0008) need switches,** and no switch may suppress a Critical.
- **`sentinel-core` and `sentinel-udm` must stay pure,** so the shared config code needs its own home.

## Decision

### 1. One environment switch: `SENTINEL_ENV`
- **Values** are exactly `dev` (a laptop), `test` (CI, shared test stacks, the test OpenCTI) or
  `prod`.
  - Anything else is `invalid_env`, including `Prod`, `production` and ` prod`. Values are never
    trimmed.
- **Unset or empty behaves as `prod`,** with the warning `env_defaulted`. Empty counts as unset
  because Compose turns a missing host variable into `""`.
- **The check.** Each service evaluates the profile before it opens any connection, and prints every
  finding.
  - Any error exits with code 78 (`EX_CONFIG`).
  - The line format is `config <level> [<code>] <NAME>[ -> <RELATED>]: <rule> (SENTINEL_ENV=<env>)`.
    No value is ever printed.
- **Unsafe config refuses start; a degraded optional stage does not.** A missing S1 model or an
  unreachable LLM starts the service with that stage unavailable, failing open (§7).
- **Refusing start loses nothing.** Input waits on durable queues (ADR 0002) or in OpenSearch, and the
  same check runs as a preflight before an instance is replaced (§10).
- **Rejected:**
  - unset = `dev`, because a forgotten variable would leave the hatches open;
  - refusing to start when unset, because it is no safer than `prod` and adds a failure mode.

### 2. What each environment allows
| Rule | dev | test | prod |
|---|---|---|---|
| `SENTINEL_DEV_INSECURE_TLS=true` (plain AMQP/HTTP, verification off, loopback included) | warning `insecure_dev_transport` | forbidden | forbidden |
| `OPENCTI_ALLOW_SYNTHETIC=true` | allowed | three-key rule (§3) | forbidden |
| Simulator runs | yes | yes | refuses |
| Secret as a plain value (§4) | allowed | allowed | `secret_plain_in_prod` |
| Another service's secret present | warning | warning | `foreign_secret` |
| Unknown name with a registered prefix, any casing | warning | `unknown_prefixed` | `unknown_prefixed` |
| Ambient variable on the denylist (§5) | warning | `ambient_forbidden` | `ambient_forbidden` |
| Raw environment block unreadable (§6.3) | warning | `snapshot_incomplete` | `snapshot_incomplete` |
| `SENTINEL_LOG` enables `trace` (§6.6) | allowed | allowed | `log_level_refused` (`debug`: warning `log_level_debug`) |
| Deprecated name (§6.4) | warning | warning | `deprecated_name` unless also set as its replacement with the same value |

`test` follows `prod` rules, except that synthetic data and the simulator are allowed.

### 3. Per-service rules in `prod`
The registry declares the rules over environment variables (§6). Rules over config files (the
`sentineld` JSON, `agents.yaml`, `opencti.yaml`) live in the owning service and are tested there.

**All services:**
- TLS is on, with verification.
- A CA path flag, when set, must name a regular file that is not group- or world-writable
  (`ca_file_unsafe`). Otherwise the system roots are passed explicitly.
- Any path that resolves under `restricted_ground_truth` is refused (`restricted_path`,
  invariant 10). This covers path flags and every `<NAME>_FILE` secret path.
- No `.env` file is read.
- `SENTINEL_LOG` follows §6.6.

**`sentineld`:**
- `workers` is explicit, the signal-log directory has mode `0700` (ADR 0009 §3), and the Critical
  bypass is on.
- Plain HTTP to OpenSearch is refused, loopback included.
- **OpenSearch is the only source.** The `sentinel.raw` AMQP source is refused, so replayed and test
  data never enter through the bus.
- **Origin is stamped from the deployment.** Every record's origin is `production`, whatever its
  `sentinelorigin` says. A record that claims another origin is processed normally. Its incident gets
  the reason "message claimed a non-production origin; stamped production by the deployment", and an
  alerting metric counts it.

**Decision on the stamping trade-off** (accepted by the user, 2026-12-04):
- **What it costs.** Invariant 9 now rests on the `prod` topology rather than on a per-message label:
  - no simulator, no `emit` network and no simulator broker user;
  - no broker user may publish to `sentinel.raw` (§10);
  - the AMQP source is refused, so the only input is the production OpenSearch.
- **Why.** A message label is reachable by an attacker in principle. Trusting it would let a forged
  `synthetic` keep a real Critical out of OpenCTI (invariant 1). The operator controls the topology,
  and hostile event content does not (invariant 7).
- **What trusting the label would have traded.** A missed real attack, in exchange for protection
  against a misrouted simulator, which the topology already prevents.

**Connector (`sentinel-cti`):**
- `OPENCTI_DEFAULT_MARKING` is `TLP:AMBER`, `TLP:AMBER+STRICT` or `TLP:RED`. The connector and the
  analysis agents both own this flag, so S2 sees the effective marking (§7).
- The `pycti` version must equal the server version (invariant 11). While OpenCTI is down, the
  connector retries with backoff and stays not ready.
- **Three keys for synthetic publishing:**
  1. `SENTINEL_ENV=test`;
  2. `OPENCTI_ALLOW_SYNTHETIC=true`;
  3. the host of `OPENCTI_URL` on `SENTINEL_TEST_OPENCTI_HOSTS` (exact host names); otherwise
     `synthetic_host_unlisted`.
- **A synthetic bundle in `prod` is a fault.** It is dead-lettered with reason `origin_policy` and
  pages the on-call through packaging's alert. The runbook `docs/runbooks/origin-policy.md` (plan
  C12) covers triage and replay. Nothing is dropped silently (invariant 1).
- **Future work:** a server-side instance marker, for example a Sentinel-created identity that exists
  only on test instances, checked through `pycti`. It needs plan 0005's test-instance provisioning
  and a live OpenCTI to verify, so it is not designed here. Until then, the three keys take three
  separate human actions.

**Analysis agents:** the S2 prerequisites (§7). Nothing in the environment overrides a guardrail in
`agents.yaml`.

**Simulator:** refuses to start in `prod`. `SENTINEL_SIM_SEED` and `SENTINEL_EMITTER_AMQP_URL` are
forbidden there.

### 4. Secrets: `<NAME>` or `<NAME>_FILE`
- A `secret` entry is given either as a value (`<NAME>`) or as a path (`<NAME>_FILE`).
  - Both at once is `secret_both_sources` in every environment.
  - `prod` accepts `_FILE` only.
- **Reading a secret file.** The path is first checked for `restricted_path`. Then every check runs on
  one open handle, so a symlink swap, a FIFO or `/dev/zero` can neither hang startup nor slip past a
  check:
  1. open once with `O_RDONLY | O_NONBLOCK | O_CLOEXEC`, following symlinks;
  2. `fstat` the handle: it must be a regular file. In `prod`, it must have no world bits and no
     group write, and be owned by root or the effective uid;
  3. read at most 65 537 bytes; more than 64 KiB is refused;
  4. require valid UTF-8, no NUL or control characters, and non-empty content; strip one trailing
     newline.

  Any failure is `secret_file_unsafe`. (Amendment 1: the mode and owner checks of step 2 apply in
  `test` as well as `prod`.)
- **Redaction.** Values live in redacting types (Rust `Secret`, Python `SecretStr`). They never appear
  in an error, a log line, the summary or the hash. The summary records only `env`, `file` or
  `unset`.

### 5. Ambient variables: a fixed denylist, no exceptions
- **Why.** Third-party code reads these variables itself, and no lint sees those reads. In `test` and
  `prod` their presence is `ambient_forbidden`; in `dev` it is a warning.
- **The list** is kept in the registry (`ambient`), so both libraries enforce the same list:
  - CA overrides: `SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`;
  - TLS settings: `PYTHONHTTPSVERIFY`, `OPENSSL_CONF`, `SSLKEYLOGFILE`;
  - proxies: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, each in either case;
  - any `*_API_KEY` or `*_BASE_URL` that is not a registered name;
  - `RUST_LOG`;
  - `OTEL_*` (no exporter is accepted, so these could only raise verbosity or redirect export).
- **No exception.** The ADR 0005 egress proxy is the registered flag `SENTINEL_LLM_PROXY_URL` (§7),
  passed explicitly to the LLM SDK.
- **Clients never read the environment.** Every client gets its CA roots, proxy and API key
  explicitly:
  - Python HTTP clients use `trust_env=False`;
  - Rust clients get explicit roots, and `no_proxy()` unless a proxy is passed in.
  - `pycti` cannot be configured this way, and the denylist covers it.

### 6. One flag registry
**6.1 Location and versioning.**
- `schemas/config/v1/flags.json` is validated by `flags.schema.json` (JSON Schema 2020-12), and
  `vectors.json` by `vectors.schema.json`.
- `registry_version` is a `const` (1), with a dated `$comment` changelog.
- **Bump rules:**
  - a new flag or optional field stays in v1;
  - a new or stricter `test`/`prod` rule is a tightening. It stays in v1 only under the wire-contract
    rule: every in-repository deployment config already satisfies it, with the evidence in the
    changelog;
  - a rename, a removal, a type change or a loosened rule goes to `schemas/config/v2/`, read
    alongside v1 during rollout.

**6.2 Entries.**
| Field | Meaning |
|---|---|
| `name` | `^(SENTINEL\|OPENCTI\|RABBITMQ\|OPENSEARCH)_[A-Z0-9_]+$`. `CONNECTOR_[A-Z0-9_]+` and further `OPENCTI_*` names validate only with `read_by: third_party`. No other shape validates, and no unprefixed name can be a flag. |
| `type` | `bool`, `int`, `duration_ms`, `string`, `enum` (`values`), `url` (`schemes`), `path` (optional `check`: `ca_file` or `dir_0700`), `list`. No floats. |
| `owners` | `sentineld`, `sentinel-cti`, `sentinel-analysis`, `simulator`, `harness` |
| `secret`, `read_by` | `secret`: `_FILE` accepted, value redacted. `read_by`: `sentinel` (default) or `third_party`. |
| `env.{dev,test,prod}` | `default`, `required`, `forbidden`, `allowed_values`, `requires`. Each `requires` item is a flag name, or `{flag, not_values}`, unmet when that flag's effective value is listed, or `{flag, explicit: true}` (§6.3), which a registry default does not satisfy. |
| `status` | `active`; `reserved` (read by no code yet); `deprecated` (`replaced_by`, `remove_after`) |
| `stage`, `description` | `S1`/`S2`/`S3` for stage flags; one sentence |

- Defaults are non-secret literals only.
- The schema has no field that could disable S0, lower a severity, change the OpenCTI admission
  threshold or override a guardrail.
- Amendment 1 adds the fields both libraries implement beyond this table, a fourth `requires`
  form, the schema's stricter name rule, and drops `dir_0700`.

**6.3 Evaluation**, identical in both libraries:
1. **Snapshot.**
   - The library reads the raw environment block: Rust through `vars_os`, Python through
     `/proc/self/environ`. A name present twice is `duplicate_env`.
   - If Python cannot read the block, that is `snapshot_incomplete` (§2). On macOS, Rust still sees
     duplicates but Python degrades. That is acceptable in `dev` only, and it is recorded both as the
     warning and in the startup summary (`snapshot: {"raw_block": false}`).
   - A variable name that is not valid UTF-8 is pinned by Amendment 1.
   - **Completeness is an input, not host detection.** A snapshot carries `raw_block: true|false`.
     The libraries set it from what they could read; vectors set it explicitly. So one vector gives
     one result on every platform. CI runs on Linux, where both libraries read the raw block.
   - A value that is not valid UTF-8 is a `type_error` on both sides: Rust sees raw bytes, Python
     sees `surrogateescape`. Vectors pin both.
2. **Empty means unset,** for every flag, secrets included.
3. **Per flag,** the first failing step ends that flag's evaluation:
   1. set but forbidden in this environment: `forbidden_in_env`;
   2. not parseable as its type: `type_error`;
   3. not in `allowed_values`: `forbidden_value`;
   4. a type-specific check fails: `url_unsafe`, `restricted_path`, `ca_file_unsafe` or
      `log_level_refused`;
   5. unset but required: `required_missing`;
   6. otherwise unset: the default applies.
4. **Across flags:** `requires_unmet` (one per missing flag, with the related name),
   `synthetic_host_unlisted`, the secret rules, `foreign_secret`, `unknown_prefixed`,
   `ambient_forbidden`, `deprecated_name` and `deprecated_conflict`.
5. **Sort** findings by (level, code, name, related) and compare them in that order.

**Parsing:**
- `bool`: exactly `true` or `false`.
- `int`: `^-?(0|[1-9][0-9]*)$` within ±(2^53−1) and the registry bounds. The schema bounds `int`
  defaults the same way, so every value is exact under RFC 8785. A vector at 2^53 is refused.
- `duration_ms`: an `int` from 0 to 86 400 000.
- `list`: comma-separated items, each non-empty, with no whitespace and no duplicates.
- `path`: absolute.
- `url`: the scheme must be listed. A non-secret URL may have no userinfo, query or fragment
  (`url_unsafe`); a secret URL may carry credentials.
- Every type: a control character is a `type_error`, and nothing is trimmed.

**`requires` triggers** on `bool` `true`; on `enum` values other than `off`; and on any other type
when it is set, `0` included.

**Explicit requirement.** A `requires` item of the form `{flag, explicit: true}` is satisfied only
by a value present in the snapshot, never by a registry default. When it is missing, the finding is
`required_missing` on that flag, with the requiring flag as the related name.

**6.4 Deprecation.** During the window a deprecated name may be set beside its replacement:
- **same value:** warning `deprecated_alias`, which is rollback-safe;
- **different values:** `deprecated_conflict`;
- **old name alone:** a warning in `dev` and `test`, `deprecated_name` in `prod`.

**The window** (user decision, 2026-12-04) lasts two develop→main releases. The old name is accepted
with the warning until the second release PR to `main` after the rename, which removes it.
`remove_after` names that release.

**6.5 Gates** (`scripts/verify.sh data`, run in CI):
1. **Schemas.** `uv run python scripts/config/check_flags.py` validates the registry and the vectors
   with `jsonschema`, as `check_rules.py` does.
2. **Unregistered.** Every literal matching a name shape in service source trees is registered.
3. **Unused.** Every `active`, `read_by: sentinel` entry appears in its owners' trees. `reserved`
   entries appear in none.
4. **Reference doc.** `docs/reference/flags.md` is regenerated and diffed.
5. **Bans** on environment access outside the two libraries:
   - ruff `TID251` on `os.environ`, `os.environb`, `os.getenv`, `os.getenvb`, `os.putenv`,
     `os.unsetenv` and `posix.environ` (this catches `from os import environ`);
   - clippy `disallowed-methods` on `std::env::{var, var_os, vars, vars_os, set_var, remove_var}`;
   - clippy `disallowed-macros` on `env!` and `option_env!`.
6. **Runtime audit.** A Python startup test installs an auditing `os.environ` and fails on any access
   outside `sentinel_config`. Rust has no such hook and relies on clippy.

Dependencies cannot be linted; §5 covers them.

**The one named exemption, `legacy-log-init`:**
- `sentinel_log::init()` (Rust) and `configure()` (Python) keep reading `SENTINEL_LOG` themselves, so
  `dev` use is unchanged.
- Services move to `init_with` and `configure_with`, which take the filter from `sentinel-config`.
- The registry records the exemption as a deprecation with the two-release window.
- In `test` and `prod`, a service startup test fails if `init()` or `configure()` is called.

**6.6 `SENTINEL_LOG` grammar.**
- **One grammar for both languages:** a strict subset of `tracing` `Targets` syntax.
  `sentinel-config` validates the value against this grammar itself, before anything hands it to
  `tracing` or to Python `logging`:
  ```
  filter    = directive *("," directive)
  directive = level / target "=" level
  level     = "trace" / "debug" / "info" / "warn" / "error" / "off"   ; lowercase only
  target    = segment *( ("::" / ".") segment ) ; segment = [a-z_][a-z0-9_]*
  ```
  - A target is a Rust module path, or a Python dotted logger name (Python sets that logger's level).
- **Codes.**
  - `trace` in any directive, per-target included (`warn,x=trace`), is `log_level_refused`.
  - `debug` anywhere is `log_level_debug`.
  - Anything outside the grammar is a `type_error`. That includes the three forms `tracing` would
    accept and that would enable trace or bypass the check:
    - a bare target with no `=level` (`warn,sentinel_pipeline`);
    - an upper- or mixed-case level (`x=TRACE`);
    - a numeric level (`x=5`).
- Vectors on both sides pin the parses and the codes, including `x`, `x=TRACE` and `x=5`.

### 7. Stage flags (ADR 0008)
| Flag | Values | Read by | Default dev/test/prod | `test`/`prod` prerequisites when not `off` |
|---|---|---|---|---|
| (S0) | none | | | S0 cannot be disabled; the schema refuses a flag naming S0 |
| `SENTINEL_STAGE_S1` | `off`, `shadow`, `on` | `sentineld` | off/off/off | `SENTINEL_S1_MODEL_PATH`, `SENTINEL_S1_MODEL_SHA256` (ADR 0007 row 12) |
| `SENTINEL_STAGE_S2` | `off`, `shadow`, `on` | analysis agents | off/off/off | `SENTINEL_LLM_EGRESS_ALLOWLIST` (https host names, no wildcards); `SENTINEL_LLM_PROXY_URL` (no userinfo, host on the registry's fixed list of egress-proxy hosts); `SENTINEL_LLM_DATA_EGRESS_ACK=true`; the provider credential via `_FILE`; a pinned model name; `OPENCTI_DEFAULT_MARKING` not `TLP:RED`; positive global, per-source and per-entity token budgets in `agents.yaml` |
| `SENTINEL_STAGE_S3` | `off`, `propose` | S3 jobs (`reserved`) | off/off/off | Proposes only (ADR 0010). No value promotes. |

- **Provisional LLM names.** The credential and model entries are reserved under provisional
  `SENTINEL_LLM_*` names. Plan C11 renames them to `feat/analysis-bus-poc`'s names at merge.
  Renaming a `reserved` entry is not a contract change, because nothing reads it.
- **`shadow` changes no output.**
  - **S1 shadow** records metrics only, and bundles are byte-identical to `off`. S1 never runs in
    the bypass dry run (plan 0007 §4.6), so it adds no Critical latency.
  - **S2 shadow** verifies notes and stores them only in the evaluation store on the analysis
    network. They never go to `sentinel.analysed` or OpenCTI, and never feed a later analysis
    (ADR 0007 row 10).
  - S2 shadow sends event content to the provider just as `on` does, so it has the same
    prerequisites.
- **`TLP:RED` never reaches an LLM provider.**
  - S2 skips an incident marked RED and adds a reason.
  - An incident can also become RED only at the connector, through the default marking. So in `test`
    and `prod`, a RED `OPENCTI_DEFAULT_MARKING` with S2 not `off` is `requires_unmet` (a vector pins
    it).
  - **The analysis service must be given the marking.** If it is not, the check above would pass on
    the registry default while the connector applies RED. So for `sentinel-analysis` in `test` and
    `prod`, S2 not `off` requires `{flag: OPENCTI_DEFAULT_MARKING, explicit: true}` (§6.3), and the
    registry default does not count. Unset with S2 `on` in `prod` is `required_missing`, and a
    vector pins it.
  - Both services take the marking from one Compose variable (§10).
- **The proxy is explicit.** `SENTINEL_LLM_PROXY_URL` is required whenever S2 is not `off` and is
  passed explicitly to the SDK. `HTTPS_PROXY` stays denied (§5).
- **A stage off by configuration** (user decision) is reported once per deployment: in the startup
  summary, the `sentinel_stage_enabled{stage}` gauge and the log resource fields. It is not reported
  per incident.
- **An enabled stage that fails,** times out, is skipped or exceeds its budget adds a per-incident
  reason, as today.
- **Off or failing fails open.**
  - S1 `off` uses `NoS1` and the S0 severity.
  - S2 `off` is the existing `proceed_without_note` path; S2 is off the forwarding path (ADR 0008).
  - No flag value can lower a severity or suppress a Critical (invariants 1 and 5).
- **Division of labour.** `agents.yaml` keeps behaviour: when analysts run, guardrails and budgets.
  The environment holds only deployment switches. Flags are read once at startup; changing one needs
  a restart.

### 8. Startup summary, config hash and drift
- **Startup line.** Each service logs one INFO line, `effective configuration`, holding this object.
  `sentineld check-config` and `python -m sentinel_config check --service <s>` print the same object
  and exit 0 or 78.
  ```
  {environment, environment_source, files: {<logical name>: <sha256 hex>},
   flags: {<name>: <typed value or null>}, registry_version,
   secrets: {<name>: "env"|"file"|"unset"}, service, snapshot: {raw_block: true|false},
   stages: {S1, S2, S3}}
  ```
- **`flags`** holds the service's non-secret flags after defaults, as typed values:
  - `bool` → `true`/`false`;
  - `int` and `duration_ms` → integers;
  - `list` → an array of strings sorted by Unicode code point;
  - everything else → a string exactly as given (paths are not resolved).
- **`files`** maps each loaded config file (the `sentineld` JSON, `agents.yaml`, `opencti.yaml`) to
  the SHA-256 of its raw bytes.
- **`config_hash`** is the lowercase hex SHA-256 of the object serialised by RFC 8785 (JSON
  Canonicalization Scheme).
  - The schema restricts every key to ASCII: flag names, logical file names (`^[a-z0-9._-]+$`) and
    stage keys (`S1`, `S2`, `S3`).
  - There are no floats, and values hold no control characters. RFC 8785 output therefore equals
    compact, sorted-key JSON with raw UTF-8 and only `"` and `\` escaped. That is what Python
    `json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` produces.
  - Rust serialises typed structs and `BTreeMap`s, never `serde_json::Value`, so the
    `preserve_order` feature can never change the order.
  - Vectors pin a non-ASCII value and a value that holds `"` and `\`.
- **Log resource fields.** `schemas/log/v1` gains two optional resource fields (additive):
  `deployment.environment.name` (the OpenTelemetry semantic-conventions name) and
  `sentinel.config.hash`.
- **Drift.** Every metrics endpoint exports `sentinel_config_info{service, environment, config_hash} 1`,
  and an alert fires when one service runs more than one hash.

### 9. Implementation: two small libraries, one registry, shared vectors
- **The libraries:** `crates/sentinel-config` and `packages/sentinel-config` (`sentinel_config`).
  - Each embeds the registry: Rust through `include_str!`, Python as package data that a gate keeps
    byte-identical to the schema file.
  - Each takes an explicit snapshot (ordered pairs of name and value) and a file opener.
  - Neither does network I/O. `sentinel-core` and `sentinel-udm` never depend on them.
- **pydantic** runs with `case_sensitive=True` and `hide_input_in_errors=True`.
  `settings_customise_sources` returns only the snapshot source (no dotenv, no secrets directory, no
  init source), and every field names its variable in full through `validation_alias`.
- **Parity.** Both libraries run every vector and compare the sorted findings, the summary and the
  hash.
- **The codes are a closed set,** and each change touches both libraries and the vectors in one
  commit.
  - **22 error codes:** `invalid_env`, `duplicate_env`, `snapshot_incomplete`, `unregistered`,
    `unknown_prefixed`, `ambient_forbidden`, `forbidden_in_env`, `type_error`, `forbidden_value`,
    `required_missing`, `requires_unmet`, `url_unsafe`, `restricted_path`, `ca_file_unsafe`,
    `secret_both_sources`, `secret_plain_in_prod`, `secret_file_unsafe`, `foreign_secret`,
    `deprecated_name`, `deprecated_conflict`, `log_level_refused`, `synthetic_host_unlisted`.
  - **4 warning-only codes:** `env_defaulted`, `insecure_dev_transport`, `log_level_debug`,
    `deprecated_alias`.
  - §2 says which error codes are only warnings in `dev` or `test`.
- **Rejected:**
  - one Rust core with a PyO3 binding: the rules are data, the vectors catch drift, the simulator is
    a separate uv project, and it would add a second native build to every Python image;
  - a remote flag service: new infrastructure, a startup dependency, and run-time flipping of
    security switches;
  - hot reload: it breaks epoch determinism.

### 10. The contract for packaging (Docker Compose)
- **Names.** A container sees only registered names. Host-side inputs such as
  `SENTINEL_AMQP_PASSWORD_<SERVICE>` stay in `deploy/.env.example`, mapped by Compose to the
  registered name.
- **Secrets.** In `test` and `prod` overlays, secrets are `secrets:` files at `<NAME>_FILE`, mode
  `0440` or stricter, owned by root or the service user.
  - No shared `env_file`.
  - Each service gets only its own secrets.
- **Ambient variables.** None of the §5 variables is set; there are no exceptions.
- **`SENTINEL_ENV`** is explicit in every service.
- **One marking.** The connector and the analysis agents both receive `OPENCTI_DEFAULT_MARKING` from
  a single Compose variable, so the two can never disagree.
- **Preflight.** The `check-config` commands run before an instance is replaced.
- **The `prod` overlay** has:
  - no simulator service, no `emit` network and no simulator broker user;
  - broker definitions that grant publish on `sentinel.raw` to no user.
- **Alerts** are packaging's: paging on `origin_policy` dead letters, and config-hash drift.
- **Gate.** Once `deploy/` exists, a gate checks each service's `environment:` keys against the
  registry and its owners.

### 11. Migration
- **Order.** One service per commit, with its tests in the same commit.
  - Entry points run the check.
  - Constructors take an explicit snapshot, so existing tests keep working.
  - Fixtures set `SENTINEL_ENV`.
- **Existing names are kept:** `OPENCTI_*`, `RABBITMQ_*`, `OPENSEARCH_*`, `SENTINEL_DEV_INSECURE_TLS`,
  `OPENCTI_ALLOW_SYNTHETIC`. Renaming them would churn deployments for no safety gain.
- **Removed:**
  - The connector's `env_file=".env"`, `extra="ignore"` and case-insensitive matching. The local
    stack stops relying on `.env` first.
  - `sentinel-ingest`'s public `allow_insecure_http`, which is now derived from the profile.

## Consequences
- **"Is this production?"** has one answer, and it defaults to yes.
- **`prod` closes:** escape hatches, ambient overrides, plain secrets and origin spoofing. Synthetic
  data needs three keys.
- **New:** two small libraries; a registry with its schema and vectors; one gate and one generated
  doc; ruff and clippy bans; an additive log-schema change; one runbook.
- **Costs:**
  - every new variable needs a registry entry;
  - developers set `SENTINEL_ENV=dev`;
  - Compose secret files must be `0440`;
  - duplicate detection is best effort on macOS.
- **Changing it.** A new `SENTINEL_ENV` value, a new code, or relaxing a `test`/`prod` rule needs a
  new ADR. Adding a flag is a registry change that security-reviewer reviews.

## Amendment 1 (2026-12-04, plan 0008 C1/C2 review)
security-reviewer and contract-guardian reviewed the registry, the vectors and the gate (plan 0008
C1, C2) and asked for these changes. All are tightenings, made before any library reads the
registry and before any deployment config exists (`deploy/` is absent), so every in-repository
config already satisfies them. The accepted text above stands; where it differs, this amendment
wins.

**A1.1 A fourth `requires` form: `{flag, source: "file"}`** (§6.2, §7).
- Met only when that secret flag was given through `<NAME>_FILE` and read without error. Unset, or a
  plain value, leaves it unmet, reported as `requires_unmet` on the requiring flag with the named
  flag as the related name. No new code.
- `SENTINEL_STAGE_S2` requires `{flag: SENTINEL_LLM_API_KEY, source: file}` in `test` and `prod`. This
  is how §7's "the provider credential via `_FILE`" is enforced in `test`, where plain secrets are
  otherwise allowed (§2). A vector pins `test`, S2 `shadow` and a plain key.
- The gate refuses the form on a flag that is not a secret.

**A1.2 Secret files in `test`** (§4). The mode and owner checks (no world bits, no group write,
owned by root or the effective uid) apply in `test` as well as `prod`: `test` follows `prod`, and §10
already requires `0440` in `test` overlays. `dev` still checks only kind, size and content.

**A1.3 Fields both libraries implement** (§6.2). The registry schema has these fields, and C3 and C4
implement every one:
| Field | Meaning |
|---|---|
| `check: log_filter` (`string`) | The §6.6 grammar. Outside it: `type_error`; in `prod`, `trace` is `log_level_refused` and `debug` the warning `log_level_debug`. |
| `check: egress_proxy` (`url`) | The host must be on the registry's `egress_proxy_hosts` (`egress-proxy`, ADR 0005), else `url_unsafe`. |
| `check: hostname` (`list`) | Every item is a lower-case DNS host name without a wildcard, else `type_error`. |
| `check: sha256_hex` (`string`) | 64 lower-case hex digits, else `type_error`. |
| `check: ca_file` (`path`) | As §3, in every environment. |
| `insecure_schemes` (`url`) | Plain schemes (`http`, `amqp`) accepted only in `dev` with `SENTINEL_DEV_INSECURE_TLS` set to `true`; otherwise `url_unsafe`. A scheme in neither list is `type_error`. |
| `minimum`, `maximum` (`int`, `duration_ms`) | The registry bounds of §6.3; outside them is `type_error`. |
| `services` | The environments each service may run in. Outside them: `forbidden_in_env` on `SENTINEL_ENV` (the simulator and the harness refuse `prod`). |
| `exemptions` | Named, time-boxed exceptions with a removal release. Scope `env_access` (`legacy-log-init`, §6.5). Scope `settings_prefix` (A1.5). |
| `requires` item `{flag, source: "file"}` | A1.1. |

`dir_0700` leaves the v1 `check` enum. Its failure has no code in the closed set, and no entry
uses it. Re-adding it with a code is additive.

**A1.4 Name rule** (§6.2). The name rule is the schema's:
- `^(SENTINEL|OPENCTI|RABBITMQ|OPENSEARCH|CONNECTOR)_[A-Z0-9_]*[A-Z0-9]$`, at most 64 characters,
  with the `CONNECTOR_*` and further `OPENCTI_*` rule of §6.2 unchanged;
- no name ends in `_FILE`, which would collide with a secret's file form;
- no name holds `S0`, `SEVERITY`, `ADMISSION`, `GUARDRAIL(S)` or `BYPASS` as an `_`-separated
  word;
- a `third_party` entry is never a secret, because a third party cannot read `_FILE`.

**A1.5 Pydantic settings in the gate** (§6.5 items 2 and 3, §9).
- Every field of a pydantic settings class outside `packages/sentinel-config` names its variable
  through a literal `validation_alias`: a string, `AliasChoices` of strings, or a module-level name
  bound once to a string.
  - "Settings class" means a `BaseSettings` subclass, a local subclass of one, or a class
    configured with `SettingsConfigDict`.
  - Otherwise the gate fails the file. That includes:
    - a field read through an `env_prefix`, own or inherited from a local base;
    - a field with no prefix at all;
    - `SettingsConfigDict(**K)`;
    - a computed alias.
- Two files still read through `env_prefix`. They are listed as `settings_prefix` exemptions, and
  the gate derives their reads (prefix plus field name):
  - `threat-intel/connector/src/sentinel_cti/settings.py`, removed by plan C7;
  - `simulator/emitter/config.py`, removed by plan C8.
- An exemption whose file no longer needs it fails as stale.

**A1.6 Non-UTF-8 names** (§6.3 step 1). A variable name that is not valid UTF-8 cannot be a
registered, prefixed or ambient name. The snapshot gets one `[error, type_error, *, null]`, however
many such names it holds. Vectors carry such names as `name_base64`. A non-UTF-8 value stays a
`type_error` on its flag.

**A1.7 `registry_extra` is test-only** (§9).
- Vectors may overlay extra registry entries, to pin deprecation and bounds before a real entry
  needs them.
- `crates/sentinel-config` and `packages/sentinel-config` expose that overlay only to tests: a Rust
  `cfg(test)` or test-only feature, and a private Python API. A service always evaluates the
  embedded registry.
