# The model gateway: an outline

- Status: **Proposed, not built.** No gateway code exists, and `analysis/agents` has no LLM provider
  dependency. This outline condenses `docs/design/ml-anomaly-pipeline.md` §5.4, §5.5 and §7 (a thought
  piece) and must not contradict them. It decides nothing; decisions go to an ADR (section 7).
- Rests on: ADR 0004 (analysis layer), ADR 0007 (AI threat model on MITRE ATLAS 2026.11), ADR 0008
  (stage S2), ADR 0015 §7 (stage flags), `.agents/rules/ai-security.md`, `analysis.md`, `security.md`.
- ATLAS IDs below are the ones ADR 0007 already checked against the pinned release. None is new.

## 1. What it is

The **model gateway** is the one code path in the analysis service that calls an LLM provider. Every
stage S2 analyst call goes through it; no analyst calls a provider SDK itself. It is an in-process
library in `analysis/agents`, not a separate service. It holds the provider credential, pins the
model from configuration, charges budgets, builds the prompt from trusted parts plus one data block,
asks for structured output, and logs each call without content. It returns either a candidate
`AnalysisNote` or a typed refusal. It never decides whether an analyst runs, and it never applies a
note: deterministic code does both.

## 2. Where it sits

```
 net: analysis (internal)                                     │ egress-proxy (analysis + egress) │  outside
                                                              │                                  │
 incident bundle                                              │                                  │
   │ run criteria from agents.yaml, decided in code           │                                  │
   ▼                                                          │                                  │
 run_analyst ─► analyst ─► MODEL GATEWAY ──── HTTPS ─────────►│ allow-list: provider host only ──┼──► LLM provider API
   ▲                            │                             │                                  │
   │                            │ candidate AnalysisNote      │                                  │
   └── apply_note (guardrails) ◄┘ or GatewayRefused           │                                  │
       or proceed without a note                              │                                  │
```

- The analysis network is internal. Its only path out is the allow-listing egress proxy (ADR 0005;
  ADR 0007 row 9). The gateway passes the proxy URL to the SDK explicitly; ambient `HTTPS_PROXY`
  stays denied (ADR 0015 §5, §7). The HTTP client never reads the environment (`trust_env=False`),
  gets its CA roots explicitly, and keeps TLS verification on (ADR 0015 §5; `security.md`).
- Forwarding must never wait for the gateway (ADR 0008). That is a requirement, not a fact today:
  `run_analyst` blocks for up to `timeout_secs` (`runner.py:83-104`), and the analysis service is the
  only route to `sentinel.analysed`. How the consumer publishes first is a precondition (section 7).
- A local embedding model (ADR 0008 S2) is not an LLM provider call. It loads through the artefact
  loader of ML guide §5.4, not through the gateway.

## 3. What it does

| Responsibility | Why | Rule or ATLAS row |
|---|---|---|
| **Pin provider and model from configuration**, never in code. The prompt template is configuration too, identified by ID and SHA-256. A change reruns the agent eval suite. | A silent model or template swap changes behaviour nobody measured | ADR 0004 Consequences; `analysis.md`; `ai-security.md` "Supply chain"; ADR 0007 row 12 (AML.T0010, AML.T0011.000) |
| **Hold the credential** as a secret type with a redacted repr, read from a `_FILE` in test and prod. It never enters a prompt, a log, an error or a template. | Key theft; prompt and configuration disclosure | `security.md` "Secrets"; ADR 0015 §7; ADR 0007 row 7 (AML.T0069.002, AML.T0085.003) |
| **Charge budgets before calling**: one call per cluster; per-entity, per-source and global token budgets; and, added here, a cap on input and output tokens per call. Three rules: (1) a missing or non-positive budget is a `BUDGET` refusal in every environment; (2) starting `sentinel-analysis` in test or prod with S2 not `off` and no budgets is `requires_unmet` (exit 78), but the `requires` list for `SENTINEL_STAGE_S2` in `flags.md:60` does not include budgets today; (3) charging atomically reserves the input tokens plus the output cap before the call, then reconciles to the real count after it. Refuse when a budget is spent. | Chaff and cost attacks must not buy analyst time or starve real incidents | ADR 0007 row 4 (AML.T0046, AML.T0034.002, AML.T0029; AML.M0004, AML.M0036); `ai-security.md` "Cost and availability" |
| **Time out and fail open.** A per-call timeout shorter than the runner's; a circuit that opens after repeated provider failures. | The model tier must never delay a Critical | `analysis.md` "Fail open"; ADR 0008 latency table (S2) |
| **Build the prompt from three parts only**: the fixed template, a closed `StructuredContext` built by code, and event content through `prompt.data_block`. The data block carries both the original and the decoded forms (decoding happens in Rust first). | Event text is data, never instructions | ADR 0007 rows 1 and 2 (AML.T0051.001, AML.T0051.002, AML.T0094, AML.T0068; AML.M0020, AML.M0033) |
| **Offer no tools.** The request declares none. A response that asks for a tool call is malformed output. | No agent actions, no exfiltration through tools | ADR 0007 row 8 (AML.T0053, AML.T0086; AML.M0029); row 1 (AML.M0030) |
| **Parse output into an `AnalysisNote` candidate.** Request structured output; validate against the closed schema. The note's analyst name, version and model come from configuration, never from model text. Code sets the note's deterministic `id` and its `incident_ref`; model text never does (invariant 6). The runner's `apply_note` then decides: citations resolve, raise-only, append-only, links stripped, size bound. | Forged evidence, biased proposals, rendered exfiltration | ADR 0007 rows 3, 9, 11 (AML.T0067.000, AML.T0077, AML.T0130) |
| **Stay stateless.** A fresh request per call. No memory, no cache of earlier outputs, nothing from other incidents except deterministic counts. | Cross-incident poisoning | ADR 0007 row 10 (AML.T0080; AML.M0031) |
| **Log every call without content**: model ID, template hash, a keyed hash of the input, token counts, latency, decision and outcome. The input hash covers the template SHA-256, the structured context and the serialised data payload, never the data block's random nonce, so the same input always hashes the same. The key stops a log reader confirming a guessed input. | Operators can see cost, failures and drift without holding event text | ADR 0007 cross-cutting (AML.M0024); `ai-security.md` "Telemetry" |
| **Obey the kill switch.** `SENTINEL_STAGE_S2=off` means the runner never calls the gateway (the existing proceed-without-note path). `shadow` still sends event content to the provider, so it needs the same prerequisites as `on`, including `SENTINEL_LLM_DATA_EGRESS_ACK=true` and an explicit `OPENCTI_DEFAULT_MARKING`; its notes go only to the evaluation store. The open circuit is the automatic switch while running. | Operators can stop all provider traffic | ADR 0015 §7 |
| **Ship a recorded-response fake** for evals and tests. | Evals run offline and reproducibly first | plan 0003 §3b and §5 item 6 |

## 4. What it must never do

- Put event content anywhere except the data block: not in the template, the system prompt, few-shot
  examples or the structured context.
- Give the model tools, network, retrieval, a shell, OpenSearch or OpenCTI.
- Send an incident marked `TLP:RED` to a provider. Deterministic code skips it first and adds a reason
  (ADR 0015 §7).
- Log or raise errors containing prompts, event content, model output text or secrets.
- Lower a severity, drop a member, or write to the bundle. Only `apply_note` adds a note.
- Decide whether an analyst runs. `agents.yaml` criteria, applied in code, decide.
- Hold a delivery or delay forwarding while it waits, retries or queues.
- Keep state between incidents, or reuse one incident's output for another.
- Read ground truth or labels (invariant 10).

## 5. The interface

```python
# SKETCH ONLY. Not built. Names follow docs/design/ml-anomaly-pipeline.md §5.5.
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from sentinel_udm import AnalysisNote

# StructuredContext is exactly the ML guide's §5.5 type: closed and typed. It holds only numbers,
# enums, pattern-valid Sentinel IDs and FeatureNames. No field can hold an event-derived string.


@dataclass(frozen=True, slots=True)
class AnalystRequest:                    # as in §5.5
    template_id: str
    template_sha256: str
    structured_context: StructuredContext  # built by deterministic code
    data_block: str                        # from sentinel_analysis.prompt.data_block only
    budget_keys: tuple[str, ...]           # entity, source, global, cluster


class GatewayRefused(StrEnum):
    BUDGET = "budget"                      # §5.5
    CIRCUIT_OPEN = "circuit_open"          # §5.5
    PROVIDER_ERROR = "provider_error"      # §5.5
    TIMEOUT = "timeout"                    # added here, proposal
    MALFORMED_OUTPUT = "malformed_output"  # added here, proposal


@dataclass(frozen=True, slots=True)
class CallRecord:                        # added here, proposal: the content-free audit line
    analyst: str                           # configured name
    incident_id: str
    model_id: str                          # from configuration
    template_sha256: str
    input_hash: str                        # keyed hash of template SHA, context and payload (no nonce)
    tokens_in: int
    tokens_out: int
    latency_ms: int
    decision: str                          # what the note proposed, as codes (ADR 0007, AML.M0024)
    outcome: str                           # "note" or a GatewayRefused value


class ModelGateway(Protocol):            # as in §5.5
    async def structured(self, request: AnalystRequest) -> AnalysisNote | GatewayRefused: ...
```

The response is §5.5's union: a candidate `AnalysisNote` or a `GatewayRefused`. The gateway writes
one `CallRecord` per call. The call is awaitable, so the runner's timeout can cancel it.

## 6. Failure modes

In every row the incident proceeds at its current severity (fail open). Forwarding must never wait
(ADR 0008); how the consumer publishes first is still open (section 7, preconditions).

| Failure | Gateway | What the incident gets |
|---|---|---|
| Provider down or unreachable | `PROVIDER_ERROR`; after repeated failures, `CIRCUIT_OPEN` without calling. At start, the service runs with S2 unavailable (ADR 0015 §1). | No note. The runner logs the outcome. |
| Timeout | `TIMEOUT` at the gateway's own limit; the runner's timeout is the backstop. | No note. |
| Over budget | `BUDGET`, before any provider call. | No note. Budget counters show it. |
| Malformed output (not the schema, extra fields, a tool call) | `MALFORMED_OUTPUT`. | No note. |
| Output breaks a guardrail (unresolved citation, wrong incident, too large) | Returns the candidate; `apply_note` rejects it whole. | No note. The runner logs the rejection code. |
| Injection in the event content | Not a failure. Deterministic code alone sets the structured context's injection flag; the analyst still runs, and the injection is evidence (ML guide §7.3). If the output was steered: a lower severity is ignored, unresolved citations reject the whole note, links are stripped. | Either a raise-only note that passed every guardrail, or no note. **Residual risk:** an attacker can steer a raise that passes every guardrail, up to Critical. The only proposed limits are a High cap when all evidence is ML findings and a check that proposed techniques exist (ML guide §7.5); neither is built. |
| Broker or OpenCTI down | Not on the gateway's path. | Bus and connector behaviour ([message-cue.md](../developer/message-cue.md) §5). |

## 7. Built versus planned

**Built** (`analysis/agents`, `analysis/config`):

| Piece | Where |
|---|---|
| `prompt.data_block`: per-call nonce markers, marker-proof JSON, data-only preamble | `analysis/agents/src/sentinel_analysis/prompt.py:26-59` |
| `apply_note`: citations resolve, raise-only capped at Critical, append-only, idempotent | `analysis/agents/src/sentinel_analysis/guardrails.py:60-101`, `137-170` |
| `sanitise_text`: strips links, images, HTML and URLs from model text | `analysis/agents/src/sentinel_analysis/sanitise.py:51-62` |
| `run_analyst`: timeout, private copy, note owned by the configured analyst, loop check, size budget, fail open with content-free logs | `analysis/agents/src/sentinel_analysis/runner.py:53-151` |
| Run criteria, `timeout_secs: 90`, `on_failure: proceed_without_note`, analysts without tools | `analysis/config/agents.yaml:3-35`; `analysis/agents/tests/test_config_no_tools.py` |
| An agent note must name its model | `packages/sentinel-udm/src/sentinel_udm/model.py:175-186` |
| Stage and LLM flags registered as `reserved` (read by no code yet) | `docs/reference/flags.md:50-61` |

**Not built:** the gateway; any provider dependency (`analysis/agents/pyproject.toml:8-12`); the
`StructuredContext` type; the audit log and its keyed hash; the circuit; the recorded-response fake;
the check that proposed techniques exist in the pinned ATT&CK or ATLAS release (ADR 0008 S2); Rust
decoding and a decoded field in the bundle (`crates/sentinel-normalise/src/decode` does not exist,
and the schema has no decoded field), so the data block cannot yet carry the decoded form; the
egress proxy (no `deploy/` exists). The sanitiser's own docstring says escaping markdown must land
before any provider is wired (`sanitise.py:17-20`).

**Preconditions before S2 is turned on** (`shadow` or `on`):

1. **Token budgets in `agents.yaml`.** ADR 0015 §7 needs them in test and prod, and none exist. The
   registry's `requires` list for `SENTINEL_STAGE_S2` (`flags.md:60`) must check them too.
2. **Forwarding while analysts run.** Every incident passes through the analysis service on its way
   to `sentinel.analysed`, yet forwarding must never wait for S2. Today `run_analyst` blocks for up to
   `timeout_secs`, so chaff that meets the run criteria could delay a Critical (ADR 0007 row 4,
   AML.T0029). No document yet says how the analysis consumer publishes first and adds the note later
   (for example, a second publish that upserts). This belongs to the analysis service design, but
   the gateway's timeouts depend on it.

**Open questions.**

1. **Budget windows and units.** The docs name per-entity, per-source and global token budgets, but no
   window (per hour, per day) and no money cap. Are cost limits needed beside token limits?
2. **Runtime kill switch.** ADR 0015 reads flags once at startup, so `off` needs a restart. Is the
   circuit enough, or is a switch without restart needed? That would amend ADR 0015.
3. **Enforcing the data block by type.** §5.5 types `data_block` as `str`. A type that only
   `prompt.data_block` can build would let the type checker enforce the rule.
4. **The key for the keyed input hash**: where it lives, and how it rotates.
5. **Refusal set.** `TIMEOUT` and `MALFORMED_OUTPUT` are added here to §5.5's three values.

**Which ADR.** None of the six proposed ADRs in the ML guide (§9.3) covers the gateway. The guide
records the in-process choice (§5.4 table), lists the library as a Should-have (§8.2), and gives it
to `opencti-integrator` as plan step 13 (§9.4). The open questions and preconditions above are
choices someone could make differently, so a **Model gateway** ADR (number not assigned) should
settle them before the build.
