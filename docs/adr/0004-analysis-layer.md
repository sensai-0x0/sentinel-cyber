# ADR 0004: Analysis layer, deterministic first, agents for depth, verified in code

- Status: Accepted (runtime implementation planned)
- Date: 2026-12-03

## Context
Rules and fingerprints are fast, cheap, explainable and testable, but they reason shallowly.
Questions like "is this one actor or two?", "which known intrusion set does this chain resemble?"
or "what should we hunt for next?" need broader reasoning, which LLM agents provide. LLMs are
also non-deterministic, costly, and exposed to prompt injection from attacker-controlled event
content.

## Decision
1. **Two tiers.** Tier 1 (Rust, deterministic) always runs: fingerprinting, correlation,
   closure, scoring. Tier 2 (Python, LLM agents) runs only when deterministic criteria say it
   adds value (`analysis/config/agents.yaml`).
2. **Prefer hooks and deterministic code.** Anything that can be a rule, a check or a hook is one.
   Agents are reserved for the concepts rules cannot express.
3. **Agents emit structured `AnalysisNote`s only**, attached to the incident. Free text lives in
   `summary` and `statement` fields.
4. **Guardrails in code, not prompts:** every claim cites evidence IDs that must resolve inside
   the incident; severity is raise-only; membership is append-only; hunt queries are proposals
   and are never executed by the agent; event content is passed as delimited data; agent failure
   means the incident proceeds without the note (fail open).
5. **Agents are evaluated like detections**: on the synthetic scenarios, with metrics for
   citation validity, agreement with ground truth, and stability across reruns.

## Consequences
- The harness must grow agent metrics before any agent ships.
- Agent calls sit after correlation and before publishing. Their latency is off the ingest hot path.
- Model choice and provider configuration are deployment settings, not code constants.
