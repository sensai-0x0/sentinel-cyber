# AGENTS.md: shared/ (code used by both languages)

Code here is used by Rust and Python services alike. It is written once in Rust and reached from
Python through a PyO3 binding, so the two languages cannot drift.

| Path | What | Guide |
|---|---|---|
| `log-normalizer/` | `sentinel-log`: the one log line every service writes (`schemas/log/v1`) | `log-normalizer/README.md` |

## Rules
`.agents/rules/rust.md`, `python.md`, `security.md`.
- The Rust crate is the implementation; the Python package only gathers inputs and calls it.
- A behaviour change is a change to the shared vectors first; Rust and Python both run them.
- The `python` feature stays off for cargo builds; maturin turns it on.
- Log lines never carry event content, secrets or labels. The normaliser is a safety net, not a
  licence.

## Done
`scripts/verify.sh` passes: `cargo test` (Rust tests and vectors) and `pytest log` (the same vectors
through the binding).
