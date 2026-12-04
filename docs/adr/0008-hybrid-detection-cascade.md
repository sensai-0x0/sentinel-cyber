# ADR 0008: Hybrid detection cascade: Rust speed, calibrated ML, LLMs inside the loop

- Status: Accepted (implementation planned in `plans/0004-hybrid-detection-cascade.md`)
- Date: 2026-12-03
- Refines: ADR 0004 (analysis layer). ADR 0004's "Tier 1" is stages S0 and S1 below; its
  "Tier 2" is stage S2. Threat model: ADR 0007.
- Loops: ADR 0010 names the inner, middle and outer loops these stages serve. "Inside the loop"
  below means the inner loop.

## Context
A SIEM stream is dominated by benign activity that resembles attack activity: administrators run
PsExec, developers encode PowerShell, backup agents read LSASS-adjacent memory, scanners touch
every share. Rules tuned for recall drown analysts. Rules tuned for quiet miss intrusions.
Neither "more rules" nor "send everything to an LLM" works:

- **Rules alone** are blind to context: who usually does this, on which host, how rare is it,
  what happened before and after.
- **An LLM on every alert** is too slow (seconds, not microseconds), too expensive at
  high event rates, non-deterministic, and is itself an attack surface (ADR 0007 rows 1, 4).
- **Classical ML alone** is fast and good at ranking, but it is evadable (AML.T0015), drifts, and
  cannot explain itself to an analyst or to OpenCTI.

False positives are not one problem. They come from at least five sources, and each has a
cheapest correct tool:

| FP source | Example | Cheapest correct tool |
|---|---|---|
| Duplicates and storms | the same rule firing 4,000 times on one host | Rust: dedup keys, coalescing windows, clustering |
| Missing context | PsExec by the patching service account, from the jump host | Rust: asset and identity criticality, allow-lists with expiry and audit |
| Commonness | a binary that runs on 9,000 hosts every day | Rust: prevalence and rarity sketches |
| Individual baselines | a user who always logs in at 03:00 from the same VPN | ML: per-entity and peer-group baselines |
| Ambiguity of intent | an encoded command that might be an installer or might be a stager | LLM: deobfuscate, read, reason, explain, on a small residue |

So the answer is a **cascade**: every stage is cheaper and faster than the next, removes or
enriches what it can decide with confidence, and passes the uncertain residue upward. Rust's
speed is the point. It lets the cheap stages see **every** event, so the expensive stages see
very few, and the decisions that matter for Critical recall never wait on a model.

## Decision

### Stage S0: Rust, deterministic, every event (target: microseconds per event)
In the pipeline process, on the normalised OCSF stream:

1. **Decode and normalise** (ADR 0007 row 2): base64 and UTF-16LE PowerShell, URL and hex escapes,
   NFKC, zero-width and bidi stripping. Keep both the original and the decoded form.
2. **Atomic matching**: hash sets and xor filters for hashes and IPs; Aho-Corasick for
   domains, paths and strings from OpenCTI indicators.
3. **Behavioural predicates**: Sigma-compatible conditions compiled to Rust closures over typed
   OCSF fields. No interpretation of rule text at run time.
4. **Sequence state machines** per entity, keyed by host, user and process tree: "A then B within
   *t* on the same host". This is where chains like `ws-to-dc-credential-theft` are found.
5. **Risk-based alerting**: each signal adds risk to its entities with decay. An incident opens
   when an entity's risk crosses a threshold or a Critical-floor fingerprint fires. Low-value
   signals contribute context without paging anyone.
6. **Context**: asset criticality (domain controllers, CI runners), identity tier (admins,
   service accounts), and expiring, owned, audited allow-lists. An allow-list can lower risk. It
   can **never** suppress a Critical-floor fingerprint.
7. **Prevalence and rarity**: count-min sketches and HyperLogLog over (process, command-line
   shape, parent, host) with sliding windows. A behaviour seen on 40% of hosts today is a
   different signal from one seen on one host for the first time.
8. **Dedup, coalescing and clustering** with deterministic keys, so one storm becomes one
   incident with N members (nothing left behind, invariant 3).

### Stage S1: classical ML embedded in Rust (target: under 1 ms per scored item)
Models trained offline in Python, exported to **ONNX**, hash-pinned (ADR 0007 row 12), and run
in-process from Rust (`ort`). No network hop.

- **Triage ranker**: gradient-boosted trees over S0 features (fingerprint IDs, risk, rarity,
  asset and identity context, chain length, time-of-day deviation). Output is **calibrated**
  (isotonic or Platt) so that "0.9" means 90% on held-out data.
- **Anomaly detectors**: isolation forest or HBOS per entity type, and peer-group baselines (UEBA).
- **Specialist classifiers**: command-line maliciousness (character n-grams, entropy, token
  rarity); DGA and suspicious-domain scoring.
- **Conformal prediction** on the ranker: each score comes with a set at a chosen error rate.
  Items whose set is `{benign, malicious}` form the **uncertain band**. That band, not a raw
  threshold, is what S2 sees.
- **Out-of-distribution routes up.** Inputs far from training data (feature drift, unseen
  sources) are uncertain by definition and are never auto-closed.

### Stage S2: LLM analysts inside the loop, selectively (target: seconds, async)
The Python agent network (ADR 0004), invoked by **deterministic criteria** only:

- **Adjudication of the uncertain band**: one call per *cluster*, not per alert. The prompt holds
  structured features plus decoded content in nonce-delimited data blocks.
- **Deobfuscation and explanation**: what does this script do, and which techniques does it show?
  The answer is checked in code (citations resolve; techniques exist in the pinned ATT&CK or
  ATLAS release) and **fed back as S1 features**, not just as prose.
- **Chain reasoning** on High and Critical incidents: one actor or two, likely next steps,
  proposed hunts (never executed by the agent).
- **Embeddings** from a local, pinned model to cluster near-duplicate incidents. They do not leave
  the analysis network.

S2 is **off the forwarding path**. An incident at or above High is forwarded at its S0/S1
severity immediately. S2 output arrives later as an `AnalysisNote` and can only raise severity.

### Stage S3: offline learning (minutes to days)
- **Distillation**: S2 verdicts on the uncertain band, filtered by agreement with S0 evidence,
  become *teacher labels* for S1. Over time the cheap tier learns what the expensive tier
  decided, and S2 volume falls.
- **Rule synthesis**: S2 proposes Sigma-style predicates for recurring patterns. They enter the
  fingerprint library only through `/new-fingerprint` and the detection gates, like a
  human-written rule.
- **Active learning**: the analyst queue is ordered partly by expected information gain, so
  human labels go where models disagree.
- **Provenance on every label** (ADR 0007 row 6). Synthetic data and LLM labels never train
  production models without a human-reviewed golden set holding.

### The two-key rule for lowering severity
Raising severity needs one reason. Lowering it below the rule severity, or closing an incident,
needs **two independent keys**: for example an S0 allow-list entry **and** an S1 calibrated
benign score outside the uncertain band. The LLM is never one of the two keys for a downgrade
(ADR 0007 row 5). **Critical-floor fingerprints are never auto-downgraded.** Only a human can,
and the decision is recorded.

### Latency and throughput budgets
| Stage | Runs on | Budget | Failure posture |
|---|---|---|---|
| S0 | every event | p99 ≤ 50 µs per event; sustained ≥ 100k events/s per core class (benchmarked) | fail open: forward at rule severity with a triage reason |
| S1 | each candidate incident | p99 ≤ 1 ms | model error or hash mismatch → S0 severity, reason recorded |
| S2 | uncertain band and High/Critical chains, ≤ 5% of incidents | p95 ≤ 30 s; per-entity, per-source and global token budgets | timeout or budget → no note; never delays forwarding |
| S3 | batch | hours | promotion only if golden-set gates hold |

The numbers are targets that `plans/0004` turns into benchmarks (`cargo bench`, criterion) and
eval gates. Changing them is a decision recorded here.

## Consequences
- New Rust components: decoder, sketches, risk accumulator, sequence engine, ONNX scorer. All are
  pure and property-tested where possible. `.agents/rules/performance.md` governs the hot path.
- New Python training code with its own rules (`.agents/rules/ml.md`): reproducible, provenance
  tracked, calibrated, exported to ONNX, never pickle.
- The evaluation programme (`plans/0003`) measures each stage separately (alert reduction,
  Critical recall, calibration, S2 escalation rate, cost) and the cascade end to end.
- Every suppression is explainable: which stage, which keys, which allow-list entry and owner.
