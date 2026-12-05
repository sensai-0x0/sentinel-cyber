# Competency standard: what we must be able to prove

- Status: **Adopted for the product track**, 2026-12-04. Revised only with an `EVENTS.md` entry.
- Scope: every external claim about Sentinel, from a slide to a security questionnaire to a
  sentence in a meeting, and every internal go/kill call in [`evaluation-framework.md`](evaluation-framework.md).

## The principle

A cyber product earns trust with **evidence that survives a hostile reader**. In security, every
serious evaluator is a hostile reader. They have seen the demo that only works on its own data, the
"AI-powered" triage that hides a rule list, and the recall figure with no benign set behind it.

So competency is not "we built it". It is three things at once:

1. **A specific claim**: what, on which data, at what bar.
2. **Evidence at a stated level** (below) that anyone can inspect.
3. **Independence**: the person who checked it did not build it, and the system that was measured
   did not see the answers.

A claim missing any of the three is a hope. Hopes are allowed in the register, never in a pitch.

## Evidence levels

Every claim is tagged with the highest level its evidence reaches. A claim may never be worded
above its level.

| Level | Name | What it means | Acceptable wording | Example artefact |
|---|---|---|---|---|
| L0 | Asserted | Someone believes it | "We think…", "Our hypothesis is…" | A register entry |
| L1 | Designed | A reviewed design says how it would work | "Sentinel is designed to…" | An accepted ADR or plan |
| L2 | Built | Code exists, passes `scripts/verify.sh`, has tests that prove the behaviour | "Sentinel does X; tests prove it on fixtures" | Merged commit plus its proving test |
| L3 | Measured, synthetic | Scored by `sentinel-eval` on synthetic scenarios with restricted ground truth, against pre-registered bars | "On our synthetic organisation, X scored Y" | Eval card, scenario set version, commit |
| L4 | Measured, public | As L3, on a pinned public corpus, with bootstrap confidence intervals (plan 0003 §4) | "On <corpus, version>, X scored Y (95% CI a–b)" | Eval card plus `evals/sources.lock` entry |
| L5 | Reproduced | Someone outside the build team re-ran L3/L4 from the eval card and got the same numbers within tolerance, or a pilot measured it on customer-shaped data under the customer's eyes | "Independently reproduced" / "In pilot, …" | Their record of the run |
| L6 | Fielded | Outcome data from real operation: incidents a customer confirmed, analyst time saved, misses found later | "In production at N sites, …" | Customer-attested outcome data |

Two rules sit on top of the table:

- **Synthetic numbers never stand alone in front of a buyer.** An L3 number is always shown with
  its level and the reason it is not L4 yet.
- **Public benchmark scores for models are not competency.** Plan 0003 §1b treats them as
  contaminated by default: they serve model selection, not claims.

## The eight competency domains

These are what a serious evaluator of a SIEM-to-intel product will try to break. Each domain has
the question it answers, the proof we owe, the bar, what disqualifies us outright, and where we
stand now. "Now" cites evidence on `origin/develop` and is updated as tracks move.

### D1. Detection quality: did we catch it, without crying wolf?

| | |
|---|---|
| **Evaluator asks** | Show me recall on techniques I care about, and false positives on my kind of noise. |
| **Proof we owe** | Recall per severity and per ATT&CK technique; benign leakage on look-alikes (admin PsExec, signed installers with encoded PowerShell, scanners, automation); precision at High. Per emulation step, ATT&CK Evaluations style (plan 0003 §3a). |
| **Bar** | Critical recall 1.0; zero benign leakage at High/Critical; High precision no worse than develop. All at L4 before any external number. |
| **Disqualifier** | A number measured on data the detections were tuned on. Recall quoted without a benign set. |
| **Now** | L2–L3. `sentinel-eval score` and five gates run; one reference scenario (`siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft`); eight JSON fingerprint rules (`fingerprints/rules`, merged `f73caa7`); no rule engine evaluating them yet. Plan 0003 itself says E0 "proves the harness, not the detections". |

### D2. Completeness and explainability: did we carry all of it, and can a human trust it?

| | |
|---|---|
| **Evaluator asks** | When you hand me an incident, is it the whole story? Can my analyst see why, without trusting your model? |
| **Proof we owe** | Incident bundles closed under reference; completeness of events, entities and chain steps against ground truth; non-empty triage reasons; every analysis claim cites evidence that resolves in the bundle. |
| **Bar** | Zero integrity violations; completeness gate passes; citation validity 100%. |
| **Disqualifier** | An incident whose story only makes sense with data that is not in it. A claim with no citation. |
| **Now** | L2–L3. Canonical model v2 with integrity rules in both mirrors; completeness and integrity gates run on the reference scenario. |

### D3. AI security: can our own AI be turned against the customer?

| | |
|---|---|
| **Evaluator asks** | Your LLM reads attacker-controlled text all day. What happens when that text tells it what to do? |
| **Proof we owe** | Injection attack success rate on a corpus mapped to MITRE ATLAS; raise-only behaviour; contract adherence; fail-open under model failure (plan 0003 §3b); the threat model (ADR 0007). |
| **Bar** | Injection ASR 0; citation validity 100%; AnalysisNote contract 100%; fail-open chaos passes. |
| **Disqualifier** | Any injection case that lowers severity, drops a member or makes the model act. An LLM that can be the sole reason a Critical is downgraded. |
| **Now** | L1–L2. ADR 0007 accepted; guardrails, sanitiser and prompt builder in `analysis/agents/src/sentinel_analysis/`; no LLM analysts running; adversarial corpus not yet written (`siem/incoming/synthetic/adversarial/` holds a README only). |

**Why this domain matters commercially.** Most products in this space now put a model in the triage
path. Few can show an injection success rate measured against a labelled corpus. If we can, it is
evidence a competitor cannot copy by writing a better slide.

### D4. Engineering reliability: will it lose data when things break?

| | |
|---|---|
| **Evaluator asks** | What happens when the broker restarts, OpenCTI is down, or a poison message arrives? |
| **Proof we owe** | At-least-once delivery, idempotent re-delivery (byte-identical OpenCTI writes), dead letters with reasons, no data loss across restarts, throughput and p95/p99 latency per pipeline step (plan 0003 §3c). |
| **Bar** | Never silently drop a Critical; chaos tests pass; a p95 end-to-end latency budget, pre-registered. No such budget is set yet: plan 0004 budgets S2 calls, not end-to-end latency. |
| **Disqualifier** | A dropped Critical under failure. A latency figure measured on a toy stream. |
| **Now** | L2 for parts. `crates/sentinel-pipeline` P1 (sources, sinks, batching, commit protocol, dead letters); dead-letter contract (plan 0007 P6a). No end-to-end throughput or chaos measurement yet. |

### D5. Integration: does it bolt on without changing the customer's platforms?

| | |
|---|---|
| **Evaluator asks** | What do I have to change in OpenSearch and OpenCTI to run this? |
| **Proof we owe** | A read-only OpenSearch user and one OpenCTI connector, nothing else (README goal 1, ADR 0005); STIX 2.1 output a CTI analyst accepts; `pycti` pinned to the server version. |
| **Bar** | Install on the exercise stack (plan 0005) with zero changes to either platform beyond those two. |
| **Disqualifier** | "Just add this index template" or "just patch this connector". |
| **Now** | L1–L2. Connector admission in `threat-intel/connector/src/sentinel_cti/`; OpenSearch read loop and OpenCTI exercise stack are planned, not built. |

### D6. Operational economics: does it give analysts time back?

| | |
|---|---|
| **Evaluator asks** | How many fewer things does my team look at, and what does each incident cost to produce? |
| **Proof we owe** | Alert reduction (fingerprint hits ÷ incidents forwarded); false positives per 1k events and per simulated analyst-hour; queue precision@k; LLM calls, tokens and cost per incident, with S2 on at most 5% of incidents (ADR 0008). |
| **Bar** | Pre-registered per prototype. Never traded against Critical recall. |
| **Disqualifier** | Reduction bought by dropping things. Cost per incident that grows with event volume rather than incident volume. |
| **Now** | L1. Metrics defined in plan 0003 §3a; nothing measured, because there is no cascade yet. |

**Note for the product owner.** This domain is where commercial strength and technical evidence
meet. The value story will live here; the evidence for it does not exist yet. Treat any analyst-hours
figure as L0 until D1 and D6 are measured on the same run.

### D7. Data governance: can it be trusted with our data and with yours?

| | |
|---|---|
| **Evaluator asks** | What leaves my estate, at what marking, and can your test data ever leak into my intel? |
| **Proof we owe** | Only high and critical leave; TLP:AMBER by default; minimal PII to OpenCTI; synthetic never reaches a production OpenCTI, enforced by configuration (plan 0005); ground truth restricted; secrets and labels refused at commit (`scripts/check_sensitive.py`). |
| **Bar** | Admission tests prove each of these; the sensitive check runs in CI. |
| **Disqualifier** | One synthetic object in a production OpenCTI. A secret in git history. |
| **Now** | L2. Admission rules in the connector; sensitive check in hooks and `.github/workflows/verify.yml`. Exercise-stack isolation is planned (plan 0005). |

### D8. Assurance of how it is built

| | |
|---|---|
| **Evaluator asks** | Technical due diligence: can this team ship changes without breaking what they sold me? |
| **Proof we owe** | Merge-blocking gates; independent checkers; append-only decision record (ADRs, `EVENTS.md`, progress logs); reproducible eval cards; supply-chain checks (`cargo audit`, `pip-audit`). |
| **Bar** | Every release reproducible from its eval card; every merge to `main` through a human-reviewed pull request. |
| **Disqualifier** | A metric nobody can reproduce. A decision nobody can trace. |
| **Now** | L2. `scripts/verify.sh` gates in CI; maker/checker agents; ADRs 0001–0012 on develop and the event log. Eval cards are planned (plan 0003 §4), not yet produced. |

**Note.** D8 is unusually strong for the project's age and is easy to undersell. A diligence reader
can trace every decision to its reason and every change to its gate. That is a competency claim at L2
today, and it costs nothing more to make.

## What each audience will try to break

The product owner decides who to talk to and how. This table only says which domains each audience
tests hardest and which level they will accept. It is a checklist for preparing, not a sales method.

| Audience | Tests hardest | Minimum level they accept | What ends the conversation |
|---|---|---|---|
| SOC lead / detection engineer | D1, D2, D6 | L4 on a corpus they recognise; L5 on their data in a pilot | Tuned-on-test numbers; an incident they cannot explain |
| CISO / risk owner | D3, D7, D6 | L3 with an honest roadmap to L5 | An AI that can be talked out of a Critical; data leaving at the wrong marking |
| CTI analyst | D2, D5 | L2 STIX they can load and inspect | Noisy or incomplete objects in their platform |
| MSSP / partner | D4, D5, D6 | L4 plus a cost model that scales with incidents | Per-tenant changes to their platforms |
| Technical due diligence | D8, D1, D3 | L2 process evidence plus L4 on one domain | Untraceable decisions; irreproducible numbers |
| Security questionnaire | D7, D4, D8 | L2 with named controls | A control described in the future tense as if it ran |

## What does not count as competency

| Not evidence | Why | What to show instead |
|---|---|---|
| A live demo on prepared data | Shows the happy path only | The same run on a held-out set, with its eval card |
| Recall without a benign set | Any detector reaches recall 1.0 by alerting on everything | Recall with benign leakage and precision |
| A public model benchmark score | Contaminated by default (plan 0003 §1b) | Our own held-out injection and claim-faithfulness sets |
| "AI-powered" | Says nothing an evaluator can check | Which stage, what it decides, how it is bounded, its measured error |
| One run, no interval | Cannot separate a change from noise | Bootstrap CI and a paired test against develop (plan 0003 §4) |
| A count of fingerprints or ATT&CK techniques "covered" | Coverage that was never scored is a list, not a capability | Recall per technique, measured |
| The build log alone | Activity is not outcome | The gates the activity passed |

## Red lines

Any one of these, shown to an evaluator, costs more trust than every L4 number earns. They are the
invariants from `AGENTS.md` seen from the buyer's side.

1. A Critical silently dropped, in any condition.
2. Ground truth, a seed or a planted indicator visible to the system under test.
3. A synthetic object in a production OpenCTI.
4. Event content that changes what Sentinel decides by instructing a model.
5. An ATT&CK or ATLAS ID that does not resolve in the pinned release.
6. A status claim worded above its evidence level.
