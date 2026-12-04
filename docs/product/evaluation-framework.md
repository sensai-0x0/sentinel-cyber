# Evaluation framework: judging ideas and prototypes

- Status: **Adopted for the product track**, 2026-12-04. Revised only with an `EVENTS.md` entry.
- Uses the evidence levels (L0–L6) and domains (D1–D8) of [`competency-standard.md`](competency-standard.md).
- Records live in [`ideation-register.md`](ideation-register.md).

## Purpose

Kill weak ideas cheaply, and make strong ones prove themselves before they cost a quarter.
Every idea moves through five **readiness levels**. Each level has entry conditions, a bar that is
written down before the work, and kill criteria. Nothing moves up on enthusiasm, and nothing is
graded by the person who built it.

## Hard filters (before any scoring)

An idea that fails any of these is not scored. It is rejected or sent back.

| # | Filter | Fails when | Outcome |
|---|---|---|---|
| F1 | Invariants | It needs any invariant in `AGENTS.md` broken or bent | Rejected |
| F2 | Non-goals | It turns Sentinel into a SIEM, an autonomous responder or an LLM with a hunch (`docs/objectives.md`) | Rejected, unless an ADR moves the non-goal first |
| F3 | Falsifiable | Nobody can state the result that would prove it wrong | Sent back: not an idea yet |
| F4 | Measurable | Neither `sentinel-eval` nor a planned plan 0003 metric could measure it | Sent back with a measurement prerequisite, or rejected |
| F5 | Named buyer | Nobody can say whose problem it solves and which domain (D1–D8) they would test it on | Sent back to the product owner |

## Readiness levels

The levels deliberately avoid the words "stage" and "loop", which mean other things in this
repository.

| Level | Name | Question it answers | Time box | Evidence level reached |
|---|---|---|---|---|
| R0 | Idea | Is it worth an hour of thought? | — | L0 |
| R1 | Probe | What is the cheapest test that could kill it? | ≤ 1 working day | L0–L1 |
| R2 | Prototype | Does it work, in the repository, behind the gates? | ≤ 2 weeks | L2–L3 |
| R3 | Pilot-ready | Does it hold on data we did not shape, under adversarial input, at a cost we can carry? | Set at R2 exit | L4 |
| R4 | Committed | Is it part of the product? | — | ADR and plan; L5 sought through pilots |

### R0 → R1: Idea

| | |
|---|---|
| **Entry** | A register entry with problem, buyer, hypothesis, falsifier, domains, invariants touched |
| **Exit** | Passes F1–F5; scored (below); a probe is designed with its kill result written down |
| **Kill** | Fails a hard filter; or scores Value ≤ 4 |
| **Decides** | Product owner |

### R1 → R2: Probe

| | |
|---|---|
| **Entry** | A probe whose kill result was written before it ran |
| **Work** | The smallest thing that could falsify the hypothesis: a spike on a branch, a query over an existing scenario, a paper walk-through with an independent checker, a structured conversation with a buyer. Probes are not merged. |
| **Exit** | The kill result did not happen; the prototype bar is pre-registered (metrics, data, thresholds, budget) |
| **Kill** | The kill result happened; or the probe showed the idea cannot be measured |
| **Decides** | Product owner, on a written probe record |

### R2 → R3: Prototype

| | |
|---|---|
| **Entry** | Pre-registered bar; an owner agent named; an independent checker named |
| **Work** | Built inside the normal workflow: branch from `develop`, tests first, `scripts/verify.sh` green. Measured with `sentinel-eval` on synthetic scenarios, including benign look-alikes and, where a model reads event content, adversarial cases. |
| **Exit** | Meets its pre-registered bar at L3; all merge-blocking gates of plan 0003 §6 still pass; the checker's verdict is "approve"; a cost and latency estimate exists |
| **Kill** | Misses the bar; or passes only by weakening a gate, a benign set or a bar; or the checker finds a red line (competency standard) |
| **Decides** | Product owner, on the checker's verdict. Not the maker. |

### R3 → R4: Pilot-ready

| | |
|---|---|
| **Entry** | R2 passed; the R3 bar pre-registered |
| **Work** | Measured on a pinned public corpus and a held-out set regenerated with a fresh seed (plan 0003 §1, §4); bootstrap CIs and a paired test against develop; security review; an eval card that reproduces the numbers |
| **Exit** | Bar met at L4 with the CI excluding the "no improvement" case; security-reviewer approves; someone outside the build team re-runs the eval card and gets the same numbers |
| **Kill** | The effect disappears on public or held-out data (overfit to synthetic); the CI includes zero; cost scales with events rather than incidents |
| **Decides** | Product owner, with the `architect` drafting the ADR and plan |

### R4: Committed

An ADR records the decision and a plan carries the work. From here the idea is product, and its
claims follow the competency standard. Pilots seek L5. Fielded outcome data is L6.

## Scoring at R0

Score each axis 0–3 using the anchors. Anchored scores replace 1–10 instinct. A score without its
one-line reason is not accepted.

### Value (max 12)

| Axis | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| **V1 Pain** | Nobody named has it | A buyer mentions it when asked | A buyer raises it unprompted | A buyer pays today, in money or analyst hours, to work around it |
| **V2 Differentiation** | Commodity: any SIEM or SOAR does it | Better on a dimension buyers rarely test | Better on a dimension buyers test (D1–D8) | Evidence a competitor cannot copy with a slide (for example a measured injection ASR) |
| **V3 Provability** | Cannot be measured | Measurable only at L0–L1 | Reaches L3 with existing tools | Reaches L4 with plan 0003 corpora |
| **V4 Fit** | Off the north star | Adjacent | Serves a README goal | Serves a README goal and the stretch goal (automated fingerprints) |

### Cost and risk (max 12; lower is better)

| Axis | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| **C1 Technical risk** | Known technique, done here before | Known technique, new here | Research question with prior art | Open research question |
| **C2 Invariant pressure** | Touches no invariant | Touches one, clearly kept | Touches several, or needs new tests to keep one | Keeping an invariant is itself uncertain |
| **C3 Data dependency** | Uses what exists | Needs a new synthetic scenario | Needs a public corpus adapter (plan 0003 work item 2) | Needs data we cannot get without a customer |
| **C4 Time to L3** | Days | Two weeks | A month | More than a month |

**Reading the score.** Value ≥ 8 and Cost ≤ 6: probe now. Value ≥ 8 and Cost > 6: probe the
riskiest axis first. Value 5–7: park, with the evidence that would raise it. Value ≤ 4: kill.
The thresholds are a default, not a verdict. Overriding one is allowed and must say why.

## Pre-registration

Before a probe or prototype runs, its record states:

1. The hypothesis, in one sentence.
2. The metric(s), with definitions from plan 0003 where one exists.
3. The data: scenario set version, corpus and lock entry, held-out seed policy.
4. The bar, as numbers, and the kill result.
5. What must not get worse (always includes the merge-blocking gates).
6. The budget: time, compute and model cost.

The record is committed before the result is. Changing any of the six after seeing a result is a
new dated entry that says what changed and why. The old bar stays visible.

## Review record (template)

Copy this into the idea's register entry at each level change.

```markdown
#### Review YYYY-MM-DD: R<n> → R<n+1> | killed | parked
- Reviewer: <name or agent>; maker: <name or agent> (must differ)
- Pre-registered bar: <link to the commit that recorded it>
- Result: <numbers, with evidence level and CI where applicable>
- Evidence: <eval card | commit | command | probe record>
- Gates still green: yes/no (`scripts/verify.sh all` at <sha>)
- Red lines checked: 1–6, none crossed / <which>
- Decision and reason: <one paragraph>
- Next falsifier: <the cheapest test that could still kill it>
```

## Failure modes this framework is built to catch

| Failure | How it shows | Guard |
|---|---|---|
| Moving the goalposts | The bar changes after the result | Pre-registration; old bars stay visible |
| Demo-driven development | Work optimises the walkthrough, not the metric | Exit criteria are metrics on held-out data, never a demo |
| Overfitting to synthetic | Strong at L3, gone at L4 | R3 requires public and held-out data |
| Goodhart on alert reduction | Fewer alerts because Criticals went missing | Critical recall 1.0 is a gate, never a trade |
| Sunk cost | A prototype survives because of effort spent | The checker decides on the bar; time boxes end probes |
| Champion grading | The person who wants it decides it worked | Maker ≠ checker at every level |
| Strategic drift | Ideas accumulate that serve no goal | V4 scoring; F2 non-goal filter |
| Silent parking | Ideas neither killed nor moved | Every register entry has a next falsifier and a date |
