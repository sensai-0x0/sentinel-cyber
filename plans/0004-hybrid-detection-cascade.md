# Plan 0004: Hybrid detection cascade (S0 Rust → S1 embedded ML → S2 LLM → S3 offline)

- Status: **Proposed**. Starts after plan 0002 lands.
- Decision: ADR 0008. Threat model: ADR 0007. Measured by: plan 0003.

## Goal
Cut false positives by an order of magnitude **without** losing a single Critical, by putting the
cheapest correct tool in front of each source of noise, and keeping the LLM tier small, selective
and off the forwarding path.

## Scope
- In: crates `sentinel-fingerprint` (S0 predicates, sequences, atomic matching), `sentinel-triage`
  (risk, context, rarity, dedup, two-key rule), `sentinel-score` (ONNX S1); Python `analysis/ml`
  (training, calibration, ONNX export); S2 invocation criteria and budgets in
  `analysis/config/agents.yaml`; benchmarks; evals.
- Out: a production feature store; online learning; GPU serving. S3 runs as batch jobs only.

## Design summary
```
OCSF event ─► S0 decode ─► atomic ─► predicates ─► sequences ─► risk + context + rarity ─► dedup/cluster
                                                                                          │ candidate incident
                                                                     S1 ranker + anomaly + conformal
                                     ┌───────────── certain malicious / Critical floor ───┤
                                     ▼                                                    ├── certain benign + 2nd key → closed (audited)
                         forward (sentinel.incidents)                                     └── uncertain band → S2 (async, budgeted)
                                     │                                                                      │ AnalysisNote (raise-only)
                                     └──────────────────────────► sentinel.analysed ◄───────────────────────┘
                                                                       S3 (batch): distil S2 → S1, propose rules, active learning
```

Interfaces (Rust):
- `trait Stage { fn process(&mut self, item: Candidate) -> Decision; }` with
  `Decision = Forward { severity, reasons } | Escalate { band } | Close { keys: [Key; 2] } | Hold`.
  `Close` is unrepresentable with one key or with a Critical floor (type-level, not a runtime check).
- Every `Decision` carries `triage_reasons` (invariant 4) naming the stage, the rule or model and version.

## Work breakdown
| # | Owner | Deliverable | Proving test |
|---|---|---|---|
| 1 | rust-pipeline-engineer | `sentinel-normalise::decode`: PowerShell `-enc`, base64, UTF-16LE, URL/hex, NFKC, zero-width/bidi strip; original kept | Property tests: decode∘encode = id; adversarial corpus from `siem/incoming/synthetic/adversarial/` decodes; bounded output size (no decompression bombs) |
| 2 | rust-pipeline-engineer | Atomic matcher (xor filter + `HashSet` for hashes/IPs, Aho-Corasick for strings), refreshed from OpenCTI pulls | Zero false negatives on planted IOCs; criterion bench ≤ 2 µs/event at 1M indicators |
| 3 | detection-engineer + rust-pipeline-engineer | Sigma-compatible predicate compiler → Rust closures over typed OCSF fields; fingerprint YAML loader | Every existing fingerprint compiles; unknown fields are a load error, not silently false |
| 4 | rust-pipeline-engineer | Sequence engine: per-entity state machines with time windows, bounded state, eviction | Reference chain found; split/slow adversarial variants found within window; memory bound holds under 10M entities (proptest + bench) |
| 5 | rust-pipeline-engineer | Risk accumulator with decay, asset/identity context, expiring audited allow-lists | An allow-list can lower risk but cannot touch a Critical floor (compile-time + test) |
| 6 | rust-pipeline-engineer | Rarity: count-min sketch + HyperLogLog, sliding windows | Error bounds verified against exact counts on synthetic data |
| 7 | rust-pipeline-engineer | Dedup and clustering keys; storm coalescing | 4,000 identical alerts → 1 incident with 4,000 members, nothing dropped |
| 8 | ml-engineer (`analysis/ml`) | Feature extraction parity (Rust is the source; Python reads exported features), GBDT ranker, isolation forest, cmd-line classifier; isotonic calibration; split-conformal; ONNX export with sha256 in `analysis/ml/models.lock` | ECE ≤ 0.05 on held-out; conformal coverage within ±2% of target; exported model reproduces Python scores within 1e-5 |
| 9 | rust-pipeline-engineer | `sentinel-score`: `ort` session, hash check at load, feature vector from S0, conformal band | Hash mismatch → fail open with reason; p99 ≤ 1 ms bench |
| 10 | opencti-integrator | S2 invocation criteria + budgets (per entity, per source, global); per-cluster calls; output → S1 features | Chaff load test: budget respected, Critical latency unchanged; injection corpus ASR = 0 |
| 11 | ml-engineer | S3 jobs: distillation with provenance, rule proposals as fingerprint drafts, active-learning queue order | Promotion blocked when any golden-set gate regresses |
| 12 | detection-auditor | Cascade evals (plan 0003 §Cascade) | Gates below |
| 13 | security-reviewer, contract-guardian | Review (new deps: `ort`, sketches, Aho-Corasick; model artifacts; new `triage_reasons` contents) | APPROVE |

## Gates
- **Critical recall = 1.0** on every scenario set, at every stage boundary, and end to end.
- Alert reduction (raw fingerprint hits → incidents forwarded) reported per scenario; target ≥ 10× on benign-heavy sets with no High/Critical recall loss.
- S0 p99 ≤ 50 µs/event and S1 p99 ≤ 1 ms (criterion, on CI hardware class; regressions > 10% fail).
- S2 escalation rate ≤ 5% of incidents; budget never exceeded; forwarding never waits on S2.
- Calibration ECE ≤ 0.05; conformal coverage within tolerance.
- No `Close` decision without two keys (property test over random decision streams).

## Risks
- **Feature skew** between Rust and Python: Rust is the only feature extractor; Python trains on
  features Rust exported. Parity test on every model.
- **Distillation bias** (the cheap tier learns the LLM's mistakes): teacher labels need S0
  agreement and are weighted below human labels; golden sets are human-reviewed only.
- **Evasion of S1** (AML.T0015): S1 cannot close alone (two-key rule); Critical floors are S0.

## Status
Proposed. Plan 0007 (the pipeline service) delivers item 3 (predicate compiler and fingerprint
loader), item 4 (sequence engine), the hash-set form of item 2, and the S1 `CandidateScorer`
interface that item 9 implements. The other items stay here. Fingerprint rules are JSON, not YAML
(user decision, 2026-12-03; plan 0007 §4.4), so item 3's loader reads JSON.
