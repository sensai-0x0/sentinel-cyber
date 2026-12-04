---
paths:
  - "analysis/ml/**"
  - "crates/sentinel-score/**"
---

# Machine learning rules (ADR 0008 stage S1, ADR 0007)

Classical ML ranks and de-duplicates at a speed and cost the LLM tier cannot. It is also
evadable and drifts. These rules keep it useful and safe.

## Role
- ML **ranks, scores and routes**. It never closes or downgrades on its own: lowering severity needs
  two independent keys, and an ML score is at most one of them. Critical-floor fingerprints are
  never touched by a model.
- Out-of-distribution input routes **up** (to S2 or a human), never down.
- S1 scoring runs in the inner loop. Training, distillation and promotion are the outer loop: they
  propose a model, and only the golden-set gates put it in the inner loop (ADR 0010).

## Features
- Rust is the **only** feature extractor. Python trains on features Rust exported, so training and
  serving cannot skew. A parity test compares them for every model.
- No ground-truth labels, scenario names or `origin` as features. Features are computed from
  what a production event would carry.

## Training
- Reproducible: pinned dependencies (`uv.lock`), fixed seeds, data snapshot hashes, recorded in the
  model card.
- **Provenance on every label**: human, LLM teacher (with model ID and prompt hash), or synthetic
  generator. LLM labels are weighted below human labels and need S0 agreement to be used.
- Synthetic data never trains a model that serves production without a human-reviewed golden set
  holding (AML.T0020, AML.M0025).
- Split by time and by entity, never randomly across one host's events, to avoid leakage.

## Outputs
- **Calibrated** (isotonic or Platt) and reported with ECE and Brier on held-out data.
- **Conformal** prediction sets define the uncertain band sent to S2. No raw magic thresholds.
- Prefer interpretable models (gradient-boosted trees, isolation forest) whose feature
  contributions can be written into `triage_reasons`.

## Artifacts (AML.T0011.000, AML.M0014)
- Export to **ONNX** only. Never `pickle`, `joblib` or `torch.load` an artifact at run time.
- Every model is listed in `analysis/ml/models.lock` with sha256, training-data hash, metrics and
  the eval card it passed. Rust verifies the hash at load; a mismatch fails open with a reason.
- Promotion runs the full plan 0003 suite. Any gate regression blocks it.
