# analysis/: between data and intel

Data (`siem/`) says *what happened*. Intel (`threat-intel/`) says *what it means to the
wider world*. Analysis connects the two: it decides which events belong together, how bad they
are, and what else an investigator should look at. This is where the agent layer works, on
top of a deterministic floor that it can extend but never weaken.

```
                 ┌──────────────── analysis ────────────────┐
siem/processed → │ Tier 1: deterministic (Rust)             │ → Incident ─┐
  Events,        │   fingerprint → correlate → score        │             │
  Findings       │   closure: nothing left behind           │             ▼
                 │ Tier 2: agentic (Python, Claude)         │ ← Incident + AnalysisNotes → threat-intel → OpenCTI
                 │   hypothesis · attribution · hunt · story│
                 └──────────────────────────────────────────┘
```

## Tier 1: deterministic (always runs)
Correlation groups findings into incidents by shared entities within time windows, follows
process lineage, and **closes the incident under reference**: every event, entity, technique
and intel hit involved goes in (ADR 0003). Scoring is pure and monotonic. Config:
`config/correlation.yaml`.

## Tier 2: agentic (runs when it adds value)
LLM analysts handle what rules can't: is this sequence one actor or two? Which of the
intrusion-set matches that code packed into the bundle fit this chain? What would we expect to see next, and where? What's the
one-paragraph story for an analyst? Config: `config/agents.yaml`.

Guardrails are enforced in code, not prompts (ADR 0004):
1. **Output is structured.** Agents emit UDM `AnalysisNote`s, nothing else.
2. **Claims are verifiable.** Every claim cites IDs that exist inside the incident. Notes with
   uncited or unresolvable claims are rejected (`claim_evidence_unresolved`).
3. **Monotonic.** Agents can propose a higher severity or extra techniques. They can never
   lower severity or remove members.
4. **Proposals, not actions.** Hunt queries are proposed for a human or a deterministic job
   to run. Agents have no tools: they do not query OpenSearch, and they neither read nor write
   OpenCTI (ADR 0007 row 8).
5. **Event content is data.** It is quoted to the model inside clearly delimited data blocks,
   and injection attempts in it are themselves a signal.
6. **Fail open.** If an agent times out or errors, the incident proceeds without its note.

## Measuring the agents
The harness grows agent metrics alongside detection metrics: claim citation validity, agreement
with the scenario ground truth (does the hypothesis name the right chain?), severity proposals
vs. labels, and stability across reruns. Agents are evaluated on the same synthetic scenarios.
