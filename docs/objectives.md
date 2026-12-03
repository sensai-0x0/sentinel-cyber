# Objectives

> Living document. The destination is allowed to move; undocumented movement is not.
> Revisions are logged in [`EVENTS.md`](EVENTS.md), and the diff is in git.

## North star

Turn a high-velocity SIEM stream into complete, explainable, measured threat intelligence.
Every piece of malicious activity becomes one incident that carries everything it is made of,
and the high and critical ones reach OpenCTI as STIX 2.1 — linked to ATT&CK, fast enough to
matter, and defensible in front of a hunter.

## What success looks like

| Question | The answer we owe | Measured by |
|---|---|---|
| Did we catch it? | Recall per severity and per ATT&CK technique | `sentinel-eval score` |
| Did we carry all of it? | Completeness: events, entities, techniques, intel refs | integrity gates |
| Did we cry wolf? | Benign leakage; High precision no worse than baseline | eval diff per branch |
| Can a human trust it? | Non-empty triage reasons; every claim cites evidence | schema + review |
| Is it safe to ship? | Only high/critical leave; synthetic never reaches a production OpenCTI; re-delivery upserts | admission tests |

## Non-goals

- Not a general-purpose SIEM or a log store. Sentinel reads a stream; it does not become one.
- Not an autonomous responder. It publishes intelligence for humans and tools to act on.
- Not an LLM with a hunch. Deterministic code is the floor; agents may raise severity, never lower
  it, and never see ground truth.
- Not a second canonical model. `schemas/` is the source of truth; everything else mirrors it.

## Now (as of 2026-12-03)

**Milestone: plan 0002 — canonical model v2, Rust normaliser, Python workspace split, bus v2.**

| Track | State | Evidence on develop |
|---|---|---|
| Canonical model v2 (OCSF 1.10.0 + STIX 2.1 + CloudEvents 1.0) | Designed, not built | ADR 0006 and plan 0002 landed; `schemas/udm/` still contains v1 only |
| Rust normaliser (`sentinel-normalise`) | Not started | `crates/` has no such crate |
| Python workspace split (`sentinel-udm`, `sentinel-analysis`, `sentinel-cti`) | Not started | `python/src/sentinel_cti` is still one package |
| Simulator emitter (deterministic clock, config, generators) | Landed, first cut | `simulator/emitter/` and `simulator/config/` in `ff25050` |
| Harness on v2 | Waiting on v2 | `sentinel-eval` still scores v1 |

The ordering is deliberate: the emitter feeds the normaliser, and the normaliser is the first
real consumer of the v2 contract. Building both against the same reference records keeps the
contract honest in both directions.

## Milestone history

| Plan | Theme | State | Landed |
|---|---|---|---|
| 0001 | Unified data model v1 + deterministic harness | Landed | `38ad9d1` (merge) |
| 0002 | Canonical model v2, normaliser, Python split, bus v2 | In progress | — |

## Open questions

- Ingest source: raw indices, OpenSearch Security Analytics findings, or both? (See
  [`architecture.md`](architecture.md).)
- Where does LLM assistance earn its cost? Alert summarisation is the safe beachhead; anything
  that lowers severity is out of bounds by invariant.
- How much simulator data belongs on `develop`? The reference datasets are large; the emitter
  and its determinism test are the durable artifacts.

## How this file evolves

- Changing the north star or a non-goal requires an ADR in `docs/adr/` and a log entry.
- Changing the "Now" table is routine: update it when a track moves, and say so in `EVENTS.md`.
- The invariants are not repeated here. They live in `AGENTS.md` and are not negotiable.
- Every status claim needs evidence. If it cannot point at a path, a command or a commit, it is
  a wish, not an objective.
