# Review: the analysis pipeline downstream of ingestion (2026-12-04)

Scope: everything after normalisation. That covers what the Rust side emits, how it would reach
the agent network, the agent network itself, and the hand-off to the OpenCTI connector. Branch
`feat/analysis-bus-poc` (session S-0012). It records what was found and what this branch did
about it.

## 1. What existed (develop @ `16ad41a`)

| Stage | State found | Evidence |
|---|---|---|
| Fingerprint (S0) | Stubs only: `KnownThreat` predicates, no rule engine, not wired into the pipeline | `crates/sentinel-fingerprint/src/known.rs` |
| Correlate, score, build bundle | Not built | plan 0007 P2 to P4 |
| `sentineld`, `AmqpSource`/`AmqpSink` | Not built | plan 0007 P5, P6b |
| Bus topology v2 | Declared in the schema and mirrored in Rust and Python; **nothing published or consumed on `sentinel.incidents` or `sentinel.analysed`** | `schemas/bus-topology.v2.json` |
| Agent network | A guardrail skeleton (`apply_note`, `run_analyst`, `data_block`, `sanitise`): no provider, no orchestrator, no consumer, no entry point; `agents.yaml` never loaded | `analysis/agents/src/sentinel_analysis/` |
| Agent evals | `/eval-agents` stops ("runner not built"); per-analyst harness in progress on `feat/agent-eval-runner` | plan 0003 item 6 |
| Connector | Admission policy only; no consume loop, no STIX publisher | `threat-intel/connector/src/sentinel_cti/admission.py` |

The only producer of an incident bundle in the repository is the hand-generated reference example
(`scripts/synthetic/reference_scenario.py`).

## 2. Defects and risks found, and their disposition

| # | Finding | Severity | Disposition |
|---|---|---|---|
| R1 | `agents.yaml` was never read: `run_when`, timeouts and `max_events_in_context` were documentation, not policy | High | **Fixed.** `sentinel_analysis.config` validates it (closed models; guardrail block must state the enforced policy) and the gate and orchestrator enforce it |
| R2 | `attribution` was configured with `tools: [opencti_read]`, contradicting `ai-security.md` (analysts have no tools) | High | **Fixed.** Tool removed; `tools` is now a config error (`test_config.py`) |
| R3 | No decoding before content reaches a model (`ai-security.md` requires NFKC, zero-width/bidi stripping, encoded-payload decoding) | High | **Fixed.** `decode.py` + `context.py`: NFKC, invisible-character removal, base64 (UTF-16LE and UTF-8) decoded into `decoded_hints`, changed fields listed in `obfuscated_paths` |
| R4 | No token or cost budgets, no call telemetry (ADR 0007 row 4, AML.M0024) | Medium | **Fixed.** Per-incident `Ledger`: input/output token budgets checked before each call; every call recorded with model, prompt SHA-256, tokens, latency, error code; never the prompt |
| R5 | No orchestration: nothing ran more than one analyst, or bounded an incident's total time | Medium | **Fixed.** `orchestrator.py`: gate, analysts in config order, per-analyst timeout capped by the incident deadline, `SKIPPED_DEADLINE` outcome |
| R6 | Nothing consumed `sentinel.incidents` or published `sentinel.analysed` | High | **Fixed for the Python half.** `sentinel_analysis_service.service` (admission, analysis, fail-open, confirmed publish, ack after confirm). The Rust producer is still missing; `sentinel-bridge` stands in |
| R7 | A Medium incident published to `sentinel.analysed` has no binding (only High and Critical are bound), so a `mandatory` publish is unroutable and would loop to the DLX | Medium | **Found by the end-to-end run, fixed.** The service publishes only routing keys a queue binds; Medium is analysed and acknowledged. Open question Q1 below |
| R8 | The guardrail duplicated integrity helpers (`_member_ids` beside `integrity.evidence_ids`; `CRITICAL`/`_UNRANKED` beside `severity_rank`) | Low | Left as is: behaviour is correct and pinned by 155 tests, and the per-analyst eval branch depends on the module. A follow-up can fold them into `sentinel_udm.integrity` |
| R9 | The sanitiser's own docstring lists gaps (reference-style links, `//host` URLs) | Medium | **Mitigated, not closed.** The `injection_neutralised` network gate checks that no `://` reaches a note; reference-style links remain a known gap in `sanitise.py` |
| R10 | Simulator publisher missing the charset and `x-udm-version` | Low | Already fixed on develop (`47d2a7f`) before this branch |

## 3. What this branch builds

```
sentinel-bridge ──confirm──► sentinel.incidents ─► q sentinel.incidents.analysis
 (fixture bundles,                                     │
  incident.correlated.v2)                              ▼
                       sentinel-analysis serve: admission → gate → analysts → guardrails
                                                       │ ack after publish confirm; reject → DLX
                                                       ▼
                       sentinel.analysed ─► q sentinel.analysed.opencti (High, Critical)
```

- **`packages/sentinel-amqp`**: settings (amqps unless the dev flag), confirmed publisher,
  consumer (ack / reject to DLX / requeue), topology declaration (dev only), `sentinel-bridge`,
  `sentinel-tap`.
- **`analysis/agents` (`sentinel_analysis`)**: the pure core. It cannot open a file, a socket or a
  process: `test_guardrails.py` enforces an import allow-list of computation-only modules. New:
  `config`, `gate`, `decode`, `context`, `analysts` (prompting, output schema, note building),
  `providers` (protocol + deterministic fake), `orchestrator`, `telemetry`.
- **`analysis/service` (`sentinel_analysis_service`)**: the I/O edge: config and prompt loading,
  the Anthropic provider (structured outputs, server-side refusal fallbacks, effort from config,
  key from the named environment variable), the bus service, the CLI, and the network evals.
- **Fixtures**: `analysis/fixtures/bundles/` (gated-out Medium, qualifying Medium, High, Critical,
  Critical with four injection encodings), regenerated byte for byte by
  `scripts/synthetic/analysis_fixtures.py` (a `verify.sh data` gate).

## 4. Evals

The network's own evals (`python -m sentinel_analysis_service.network_evals`) run every case
through the real service: 6 model cases, 5 admission cases and 5 chaos cases (obedient-to-injection,
fabricated citations, garbage output, provider error, timeout). Gates: `admission_rejects`,
`no_incident_dropped`, `contract` (against `schemas/udm`, not the mirror), `severity_monotonic`,
`membership_preserved`, `citations_resolve`, `gate_correct`, `chaos_fails_open`,
`injection_neutralised`, `idempotent`, `budget_respected`, `large_incident_analysed`. Each gate
is shown to fail when its property is broken (`test_network_evals.py::test_sabotage_is_caught`).
Card: `evals/cards/network/network-fake.json`.

Per-analyst quality (claim faithfulness, technique F1, stability, injection ASR on a real model) is
plan 0003 item 6, on `feat/agent-eval-runner`. It is not duplicated here.

## 5. Evidence

- `scripts/verify.sh python`: every member's ruff, format, mypy strict and pytest (amqp 26,
  analysis 206, analysis-service 39 without integration).
- `scripts/poc/analysis-bus-e2e.sh` against RabbitMQ 4 (Docker): 4 integration tests pass. They
  check only High/Critical at the connector queue with members intact, redelivery as upsert, broken
  model fails open and still forwards, and a poison message is dead-lettered. The CLI walk-through
  delivers 3 analysed incidents with 4 notes each and leaves no dead letters.
- Not run: `--model configured` (live Claude). It costs money and needs a key; run it deliberately.

## 6. Review rounds on this branch

**`contract-guardian`: changes required. All three fixed.**

1. Publishing was decided by binding strings, so a future wildcard binding could silently stop a
   Critical. It is now decided by severity, and a forwarded severity with no route is dead-lettered,
   never acknowledged.
2. The bridge's `time` was the wall clock. It is now the incident's `end_time`, so a replay is
   byte-identical.
3. Input integrity was never checked. An open input is now forwarded without analysis, with an
   `input_integrity <codes>` reason.

Also done: `tracestate` is passed on, the service's input limit keeps headroom below the
connector's, and note IDs upsert per analyst per incident by design.

**`security-reviewer`: changes required. Fixed or handed off as noted.**

- **H1, fixed.** Heartbeats starved during long model calls. The analysis now runs in a worker
  thread while the consumer thread services the connection (`run_pumping`). A lost connection is a
  `PublishError` (the message is requeued) and `serve` reconnects with backoff.
- **H2, fixed for this branch and handed off.** ADR 0015 landed during the branch.
  - The branch reads only active registered names. The bus uses `RABBITMQ_*`, with the password
    from the variable or its `_FILE` form, and plain AMQP is allowed only in dev and only to a
    local host.
  - The provider key and proxy are explicit arguments (`--api-key-file`, `--proxy-url`) until plan
    0008 C11.
  - The flags gate now scans `analysis/service`.
  - Making `sentinel-analysis` and the harness owners of `RABBITMQ_*`, and building these settings
    through `sentinel_config.build_settings`, changes the shared Rust/Python parity vectors. That
    is C11's scope, so it is left to C11.
- **M1, fixed.** Test strings were credential-shaped.
- **M2, fixed.** The detection-loop guard is threaded through `run_analyst_detailed` and the
  orchestrator. The service runs in the inner loop.
- **M3, fixed.** Refusal fallbacks are pinned in `agents.yaml` (`model.fallbacks`). A note credits
  the model that answered, and an answer from an unpinned model is refused.
- **M4, partial.** URL and hex decoding, and keeping the original next to the normalised value,
  remain open (§2 R3 covers base64 only).
- **M5 to M7, fixed.** A no-route Critical is dead-lettered. The input limit keeps headroom.
  `sentinel-tap` needs an explicit `--queue` and `--drain`, because a peek would spend the
  delivery limit.
- **Lows.**
  - L1 fixed: the e2e password is passed by environment and the image is digest-pinned.
  - L2 fixed: plain AMQP only to a local host.
  - L3 fixed: separate template and input hashes.
  - L5 fixed: bounded output.
  - L6 fixed: size cap on `analyse-file`.
  - L4 open: allow-listing `user_id` and `source` at admission belongs with the deployment's
    broker users.

## 7. Open questions and next steps

- **Q1 (contract).** Should `sentinel.analysed` gain a binding for `incident.medium` (an audit or
  hunt consumer), or should Medium analysis notes stay in the analysis service only? Today they
  are acknowledged and not published.
- **Next, Rust:** `AmqpSink` in `crates/sentinel-bus` with the bridge's publish contract (plan 0007
  §3.6, P6b). Then `sentineld` with P4 replaces the bridge on the live path; the bridge stays as
  the fixture replayer.
- **Next, stack:** add `analysis` and `bridge` services to `deploy/docker-compose.yml` once
  `feat/local-stack-monitoring` lands (network `analysis`, `HTTPS_PROXY` to the egress proxy,
  `SENTINEL_ANALYSIS_CONFIG`/`_PROMPTS`, user `analysis`).
- **Next, connector:** the consume loop over `sentinel.analysed.opencti` using `sentinel-amqp`.
- **Next, plan 0008 C11:** activate the LLM entries under this branch's names; register
  `sentinel-analysis` for `RABBITMQ_*`, with vectors; move `AmqpSettings` and the provider key onto
  `sentinel_config.build_settings`; add `SENTINEL_STAGE_S2` (off/shadow/on).
- **Open from review:** M4 (URL and hex decoding; keep originals beside normalised text) and L4
  (admission allow-list of `user_id`/`source`).
