# Ideation register

Live ideas, how far each has got, and what would kill it. The rules are in [`README.md`](README.md),
the levels and scoring in [`evaluation-framework.md`](evaluation-framework.md), and the evidence
levels in [`competency-standard.md`](competency-standard.md).

Append-only: entries gain dated review records; they are never rewritten. A killed idea stays here
with its reason, so nobody has to kill it twice.

## Summary

| ID | Idea | Readiness | Evidence | Value (V2–V4, of 9) | Cost (of 12) | Next falsifier | Updated |
|---|---|---|---|---|---|---|---|
| T1 | Bolt-on bridge: OpenSearch → OpenCTI with no platform changes | Committed (ADR 0001, 0005) | L1–L2 | — | — | Exercise-stack install (plan 0005) | 2026-12-04 |
| T2 | Deterministic-first cascade; LLM on ≤ 5% of incidents | Committed (ADR 0008) | L1 | — | — | S0+S1 settle share on held-out | 2026-12-04 |
| T3 | Incident assembly with context cuts false positives without losing Criticals | Committed (README goal 3) | L1 | — | — | Incident vs single-alert precision, paired | 2026-12-04 |
| I-001 | Fingerprint proposals mined from an adversary-action graph | R0 | L0 | 7 | 9 | Can recurring paths be found at all in the scenarios we have? | 2026-12-04 |
| I-002 | Per-release AI assurance report: injection ASR, citation validity, fail-open | R0 | L0–L1 | 8 | 5 | Can the ASR runner produce one reproducible number offline? | 2026-12-04 |
| I-003 | Incident bundle as an audit-grade evidence record | R0 | L2 (the bundle) / L0 (the use) | 6 | 3 | Can a reviewer rebuild the story from the bundle alone? | 2026-12-04 |
| I-004 | Detection assurance: score a customer's existing rules with the eval harness | R0 | L0 | 7 | 8 | Can one SigmaHQ rule plus its regression data be scored end to end? | 2026-12-04 |
| I-005 | Detect attacks on the customer's own AI tools from their telemetry | R0 | L1 | 7 | 7 | Does one ATLAS-mapped scenario produce a correct incident? | 2026-12-04 |

**V1 (pain) is left blank on purpose.** It is a buyer judgement, and it belongs to the product owner's
elicitation, not to an engineering guess. Each idea lists the questions that would score it. Until V1
is scored, no idea leaves R0.

---

## Core theses

These are already committed by ADRs. They are not re-scored. They are tracked because the product
case rests on them, and their evidence is still low.

### T1 · Bolt-on bridge

- **Claim.** Sentinel joins an existing SOC with a read-only OpenSearch user and one OpenCTI
  connector, and nothing else changes in either platform (README goal 1; ADR 0005).
- **Domains.** D5, D7.
- **Evidence now (L1–L2).** ADR 0005 accepted; connector admission in
  `threat-intel/connector/src/sentinel_cti/admission.py`; pipeline P1 in `crates/sentinel-pipeline`.
  Not built: the OpenSearch read loop and the exercise stack (plan 0005).
- **Kill result.** Installing on the exercise stack needs any change to OpenSearch or OpenCTI beyond
  the read-only user and the connector.
- **Next falsifier.** Plan 0005 exercise-stack install, with a written list of every change made to
  either platform. The list must be empty apart from those two.

### T2 · Deterministic-first cascade

- **Claim.** Deterministic stages (S0 Rust fingerprints, S1 embedded ML) settle most incidents; the
  LLM stage S2 sees at most 5% of them, and code checks its output (README goal 2; ADR 0008).
- **Domains.** D1, D3, D6.
- **Evidence now (L1).** ADR 0008 accepted; plan 0004; eight JSON fingerprint rules in
  `fingerprints/rules`; no rule engine, no S1, no S2 running.
- **Kill result.** On a held-out set with benign look-alikes, S0+S1 cannot settle 95% of incidents
  without breaking Critical recall 1.0.
- **Next falsifier.** Once the S0 rule engine runs: stage accounting (plan 0003 §3a) on the golden
  and held-out sets.

### T3 · Assembly with context cuts false positives

- **Claim.** Assembling related events into one incident and scoring it with context before setting
  severity cuts false positives compared with single-alert rules, without losing Criticals
  (README goal 3).
- **Domains.** D1, D6.
- **Evidence now (L1).** The incident bundle and correlation are designed; the completeness gate runs
  on one reference scenario.
- **Kill result.** On the same scenario set, incident-level High precision is not better than a
  single-alert baseline with the CI excluding zero, or Critical recall drops below 1.0.
- **Next falsifier.** A paired comparison: the same fingerprints scored per alert and per incident,
  with McNemar's test against the per-alert baseline (plan 0003 §4).

---

## Ideas

### I-001 · Fingerprint proposals mined from an adversary-action graph

- **Origin.** README stretch goal; a stated focus for Orion Defensive AI.
- **Problem.** Writing fingerprints by hand does not keep pace with adversary behaviour.
- **Hypothesis.** If adversary behaviour is a graph of entities linked by ATT&CK-mapped actions,
  recurring paths in confirmed incidents and OpenCTI intel can be mined and proposed as fingerprints
  that pass the eval harness.
- **Falsifier.** Proposed fingerprints pass the harness (true-positive, true-negative and evasion
  cases) at a rate no better than a naive baseline, such as one rule per frequent technique pair.
- **Buyer and domains.** Detection engineering leads; D1, D8.
- **Invariants touched.** 4 (explainability: a mined rule must say why it exists), 10 (mining must
  never read ground truth). Both look keepable.
- **Score.** V2 3 (a measured proposal pass rate is hard to copy) · V3 1 (one scenario exists, so
  nothing can be mined or measured beyond L1 yet; rises to 2 with more scenarios) · V4 3 (serves the
  goals and the stretch goal) = **7**. C1 3 (open research question) · C2 2 (ground-truth isolation
  needs new tests) · C3 2 (needs public corpora) · C4 2 = **9**.
- **Reading.** Value 7 means park by default. **Override:** this is the stated stretch goal, so a
  one-day probe on the riskiest axis (C1) is worth it now. The override is recorded here, as the
  framework requires.
- **Probe design.** On the scenarios that exist plus Atomic Red Team-derived scenarios once the
  adapter lands: are there any recurring multi-step paths at all? Kill result: fewer than a handful of
  paths recur across scenarios, so there is nothing to mine yet. That would park the idea behind
  corpus work, not kill it.
- **Questions for the product owner.** Do detection leads trust machine-proposed rules, or only
  rules a person signs? Would they pay for proposals, or only for proven rules?

### I-002 · Per-release AI assurance report

- **Problem.** Buyers are told products use AI safely. Almost nobody can show a measured number.
- **Hypothesis.** A per-release report of injection attack success rate, citation validity, contract
  adherence and fail-open results, each reproducible from an eval card, is evidence a CISO or a
  diligence reader values and a competitor cannot copy with a slide.
- **Falsifier.** The numbers cannot be made reproducible within tolerance across reruns; or buyers
  shown a sample report do not change their assessment of D3.
- **Buyer and domains.** CISO / risk owner, technical due diligence; D3, D8.
- **Invariants touched.** 7 (event content is hostile) is the subject; 10 (the analysts never see
  labels) must hold during the run.
- **Score.** V2 3 · V3 2 (L3 once the runner exists; plan 0003 work item 6) · V4 3 = **8**.
  C1 1 · C2 1 · C3 1 (needs the adversarial corpus, plan 0003 work item 5) · C4 2 = **5**.
- **Reading.** Probe now, once V1 is scored.
- **Probe design.** Plan 0003 work items 5 and 6 at minimum size: twenty injection cases, a
  recorded-response fake model, one ASR number, rerun five times. Kill result: the number moves
  between reruns with the same inputs.
- **Questions for the product owner.** Which question in a buyer's AI risk review is hardest to
  answer today? Would a report replace questionnaire answers, or only support them?

### I-003 · Incident bundle as an audit-grade evidence record

- **Problem.** After an incident, teams rebuild the story from many systems, and the rebuilt story
  is hard to defend.
- **Hypothesis.** The incident bundle, closed under reference with lineage and deterministic IDs, is
  already close to an evidence record a reviewer can rely on without going back to the SIEM.
- **Falsifier.** An independent reviewer, given only the bundle, cannot reconstruct the timeline and
  the reasons for each severity decision.
- **Buyer and domains.** Incident response and compliance leads; D2, D7.
- **Invariants touched.** 3, 4, 6 are the substance. No pressure on any of them.
- **Score.** V2 2 · V3 2 · V4 2 = **6**. C1 0 · C2 1 · C3 1 · C4 1 = **3**.
- **Reading.** Value 6 means park. **Override:** cost 3 is the lowest here, so the probe is worth
  running to settle V1 and V2.
- **Probe design.** A paper walk-through: someone outside the build team reads the reference
  scenario's bundle and writes the timeline. Compare it with ground truth. Kill result: material
  steps missing or wrong.
- **Questions for the product owner.** Who asks for the post-incident record, and in what form? Does
  "carries everything it is made of" change a buying decision, or only an analyst's day?

### I-004 · Detection assurance for existing rules

- **Problem.** Teams count the rules and techniques they "cover", but rarely know which rules fire on
  real attack telemetry and which stay quiet on benign look-alikes.
- **Hypothesis.** The eval harness, fed with a customer's existing rule logic and pinned public
  corpora, gives a measured coverage report that teams cannot get from a coverage map.
- **Falsifier.** Translating outside rules into something the harness can score loses so much
  meaning that results are not trusted; or the work is mostly rule translation, not measurement.
- **Buyer and domains.** Detection engineering leads, MSSPs; D1, D8.
- **Invariants touched.** 10 (customer rules must never see labels); 9 (results on synthetic data
  must be labelled synthetic).
- **Score.** V2 2 · V3 2 · V4 3 = **7**. C1 2 (rule translation fidelity) · C2 1 · C3 2 (corpus
  adapters, plan 0003 work item 2) · C4 3 = **8**.
- **Reading.** Park until the predicate compiler (plan 0004) and one corpus adapter exist; both are
  on the roadmap anyway.
- **Probe design.** One SigmaHQ rule with its regression data, scored end to end. Kill result: it
  cannot be done without hand-editing the rule's meaning.
- **Questions for the product owner.** Is this a product, a service, or a door-opener for the main
  product? Who owns the budget for "are our detections any good"?

### I-005 · Detecting attacks on the customer's own AI tools

- **Problem.** Customers now run AI tools and agents. Their SIEMs carry the telemetry of attacks on
  those tools, and few detections look for them.
- **Hypothesis.** The ATLAS-driven detections Sentinel needs to protect itself (ADR 0007) transfer to
  the customer's AI estate with modest extra work.
- **Falsifier.** The telemetry customers have does not contain the signals, so detections would need
  new data sources Sentinel does not read.
- **Buyer and domains.** CISO / risk owner; D1, D3.
- **Invariants touched.** 7 is central. ATLAS IDs must resolve in the pinned 2026.11 release
  (`/atlas-lookup`).
- **Score.** V2 2 · V3 2 · V4 3 = **7**. C1 2 · C2 1 · C3 2 (no such telemetry in the synthetic
  organisation yet) · C4 2 = **7**.
- **Reading.** Park; the evidence that would raise it is a data-availability answer, which is
  elicitation, not engineering.
- **Probe design.** One synthetic scenario of injection aimed at a customer's AI tool, mapped to an
  ATLAS case study already cited in the README, through the normaliser. Kill result: the normaliser
  has no field that carries the signal.
- **Questions for the product owner.** Which AI tools do target buyers run, and what logs do those
  tools emit into the SIEM today?

---

## Entry template

```markdown
### I-NNN · <short name>

- **Problem.** <whose, in one sentence>
- **Hypothesis.** <one sentence, falsifiable>
- **Falsifier.** <the result that proves it wrong>
- **Buyer and domains.** <who; D1–D8>
- **Invariants touched.** <numbers from AGENTS.md, and whether each is clearly kept>
- **Score.** V1 _ · V2 _ · V3 _ · V4 _ = _ (one-line reason each). C1 _ · C2 _ · C3 _ · C4 _ = _.
- **Reading.** <probe now | probe riskiest axis | park, with what would raise it | kill>
- **Probe design.** <smallest test; kill result written first>
- **Questions for the product owner.** <what elicitation would settle V1 and V2>
```
