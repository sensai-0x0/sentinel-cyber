# Eval cards

One card per recorded eval run (plan 0003 §4): verdict, gates, tracked metrics with CIs, and the
provenance needed to reproduce it (commit, case-set hash, SUT hash, seeds, model ID). Agent cards
are written by `python -m sentinel_agent_evals` and end in `-agents.md`. Commit a card when it
records a decision (a release, enabling an analyst, a model change); ad hoc runs use a temporary
`--card-dir`.
