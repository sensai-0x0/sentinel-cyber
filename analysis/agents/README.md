# sentinel-analysis (agent network)

Consumes incident bundles from `sentinel.incidents`, lets analysts add `AnalysisNote`s under
code-enforced guardrails, and publishes to `sentinel.analysed` (ADR 0004, ADR 0005). This is a
skeleton: no model provider is wired in yet.

| Module | What |
|---|---|
| `sentinel_analysis.guardrails` | `apply_note(bundle, note)`: citations resolve or the note is rejected; severity raise-only (capped at Critical); membership append-only; hunts stay proposals. Returns a new bundle. |
| `sentinel_analysis.runner` | `await run_analyst(analyst, bundle, timeout)`: fail open on timeout, error or rejection, with a content-free log line |
| `sentinel_analysis.prompt` | `data_block(obj)`: untrusted JSON inside a per-call nonce-delimited block that the data cannot forge or close |

The agents never read ground truth: `tests/test_no_ground_truth.py` fails if `src/` references
`restricted_ground_truth`, `scenario.json` or the `Scenario` model.

```bash
uv run --package sentinel-analysis pytest analysis/agents
uv run mypy --strict analysis/agents/src
```
