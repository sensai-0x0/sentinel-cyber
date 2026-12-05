# sentinel-analysis-service

The I/O edge of the agent network. `sentinel_analysis` (analysis/agents) is the pure core: it
cannot read files, open sockets or call a provider by itself. This package gives it those edges:

| Module | What |
|---|---|
| `loading` | Reads `analysis/config/agents.yaml` and the analyst prompts (`analysis/config/prompts/`). |
| `anthropic_client` | The configured provider (Claude), behind the core's `ModelClient` protocol. |
| `service` | Admission, analysis, fail-open and confirmed publishing: `sentinel.incidents.analysis` to `sentinel.analysed`. |
| `cli` | `sentinel-analysis serve` and `sentinel-analysis analyse-file`. |
| `network_evals` | The agent network's own evals (gates over the whole network, not one analyst). |

```bash
uv run sentinel-analysis analyse-file analysis/fixtures/bundles/critical-injection.json
uv run python -m sentinel_analysis_service.network_evals --out evals/cards/network
```
