# Product track: Sentinel as a commercial cyber product

This folder is where Sentinel is discussed and evolved as a product, not only as a codebase.
It answers three questions, in this order:

1. **What must we be able to prove** to be taken seriously by a buyer, a partner or an investor?
   → [`competency-standard.md`](competency-standard.md)
2. **How do we judge an idea or a prototype** before it costs us more than it is worth?
   → [`evaluation-framework.md`](evaluation-framework.md)
3. **Which ideas are live, how far has each got, and what would kill it?**
   → [`ideation-register.md`](ideation-register.md)

## Why this track exists

The engineering side of this repository already refuses to believe itself. Detections are scored
against labels the system never sees. Authors never grade their own work. Every status claim points
at a path, a command or a commit. The product side should not be held to a lower bar than the code.

The commercial side has a different failure. Strategy, positioning, buyer elicitation and curation
are strong here and are not the bottleneck. The bottleneck is **evidence**: turning "we can do this"
into something a sceptical evaluator can check, repeat and fail to break. That is what this track is
for.

## Division of labour

| Who | Owns | Does not own |
|---|---|---|
| Product owner (human) | The buyer, the wedge, pricing, partners, what to ask and whom; the go/kill call at readiness R2 and above | Grading a prototype they championed |
| `architect` | Turning a committed idea into an ADR and a plan | The commercial case |
| Maker agents | Building prototypes inside their usual scope and gates | Grading their own prototype |
| `detection-auditor`, `security-reviewer`, `contract-guardian` | Independent, read-only verdicts on prototypes | Building them |

Makers never grade their own work. That rule applies to ideas as well as code.

## Rules of the track

1. **Every claim carries an evidence level** (L0–L6, defined in the competency standard). No
   sentence, slide or conversation may claim more than its level supports.
2. **Synthetic is labelled synthetic.** A number measured on the synthetic organisation is never
   presented as a field result.
3. **The bar is written before the test** (pre-registration). Changing it after the result is a new
   entry that says so, not an edit.
4. **No market figures, customer names, prices or partner terms in git.** Strategy and commercial
   detail stay in the product owner's own tools. This track holds the technical case and its
   evidence, which must survive being read by anyone.
5. **No third-party claims from memory.** Name competitors, datasets and standards only when you
   have checked them (`.agents/rules/docs-and-plans.md`).
6. **The invariants are not tradeable.** An idea that needs one of the invariants in `AGENTS.md`
   broken is rejected at R0, whatever its commercial upside. Changing the north star or a non-goal
   needs an ADR (`docs/objectives.md`).
7. **History is append-only.** As in `docs/EVENTS.md`: a correction is a new entry that points at
   the old one.

## How it evolves

| Change | Where | Needs |
|---|---|---|
| New idea | Row and entry in `ideation-register.md` at R0 | Problem, buyer, falsifier, invariants touched |
| Idea moves up a readiness level | Its register entry gains a dated review record | The exit criteria of its level, checked by someone who did not build it |
| Idea killed or parked | Its register entry gains a dated review record with the reason | Nothing else. Killing ideas cheaply is the point |
| Idea committed to the product | An ADR in `docs/adr/` and a plan in `plans/` | R3 passed |
| The standard or framework changes | Edit here, plus an `EVENTS.md` entry saying what moved and why | A reason, not a mood |

Discussion happens in the register entry itself: open questions, the arguments for and against, and
the decision. A discussion that ends without a decision records "undecided" and the evidence that
would settle it.
