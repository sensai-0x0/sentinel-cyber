"""The agent network's own evals (plan 0003 §3b, network level).

Per-analyst quality (claim faithfulness, technique F1, stability) is the per-analyst harness's job
(``sentinel_agent_evals``). These evals score the *network*: everything between a correlated message
arriving and an analysed message leaving. Every case runs through the real
:class:`~sentinel_analysis_service.service.AnalysisService` (admission, gate, orchestrator,
guardrails, fail-open, message building), with a deterministic model by default.

    uv run python -m sentinel_analysis_service.network_evals [--model fake|configured]
        [--out DIR] [--baseline CARD.json]
"""
