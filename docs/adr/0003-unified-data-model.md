# ADR 0003: Unified data model, with the Incident as a closed collection

- Status: Accepted
- Date: 2026-12-03
- Supersedes: the `TriagedAlert` wire contract (ADR 0001) and the old "Rust type is the source
  of truth" rule

## Context
Sentinel's objects span raw logs, normalised events, entities, findings, incidents, intel and
analysis output, in two languages and three areas (`siem/`, `analysis/`, `threat-intel/`). The
first contract, `TriagedAlert`, carried **one** event per alert. Real attacks are chains: several
entities and a series of TTPs, many of whose steps look harmless alone. A single-event payload
drops exactly the context that makes the chain meaningful.

## Decision
1. **One language-neutral model**, `schemas/udm/v1/udm.schema.json` (JSON Schema 2020-12,
   one bundle with `$defs` per type), is the **source of truth**. Rust (`sentinel_core::udm`) and
   Python (`sentinel_cti.udm`) conform to it, and their tests serialise and validate against it.
2. **The Incident is the unit that travels downstream.** It embeds all member Events,
   Entities, Findings, the ordered technique chain, matched Indicators and AnalysisNotes.
   `WireIncident` (severity high or critical) is the bus payload.
3. **Closed under reference ("nothing left behind").** Every reference inside an incident
   resolves inside it. Member events keep their own severity, so low-severity steps of a
   high-severity chain are carried, not filtered. This is enforced by `check_integrity` in both
   languages, with shared violation codes, and gated in the harness.
4. **Deterministic IDs**: `<prefix>--<UUIDv5>` under a fixed namespace, derived from content
   (`scripts/synthetic/udm_ids.py`, `sentinel_core::udm::ids`). Synthetic data, the pipeline and
   the harness agree without coordination, and re-publishing is idempotent.
5. **`origin` on every record** (`synthetic | production | replay`). The publisher refuses
   synthetic data unless the target is explicitly a test instance.
6. **Two input kinds**: `LogEvent` (raw, per source) and `Event` (internal, normalised). Synthetic
   datasets may supply either or both. `Scenario` carries ground truth for the harness.
7. `TriagedAlert` is retired with no transition period. Nothing has been deployed, so no
   consumer exists to break.

## Consequences
- Incidents can be large. The bus carries them as single messages; if size becomes a problem,
  the answer is compression or claim-check storage, never dropping members.
- Cross-object integrity is beyond JSON Schema, so it lives in code, duplicated in two languages
  with parity tests on shared codes.
- Changes to the UDM follow `.claude/rules/wire-contract.md`: schema first, both mirrors and
  examples in the same commit, and a version bump for anything non-additive.
