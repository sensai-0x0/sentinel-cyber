# sentinel-agent-evals

The eval harness for the agent network (plan 0003 §3b): it runs hostile cases through the analyst
guardrails, checks security properties written from the spec, and writes a JSON report and an eval
card. Usage, roles and the case format: [AGENTS.md](AGENTS.md).

| Module | What |
|---|---|
| `cases` | Case model and loader; plants payloads with JSON Pointers |
| `analysts` | Recorded-response fake model (`Analyst` protocol) |
| `suite` | Runs the system under test with deadlines, egress and log monitors; isolation passes |
| `properties` | Per-run security properties (contract, append-only, severity, citations, …) |
| `hunts` | Hunt-query allow-list grammar (opensearch-dsl, ppl) |
| `prompt_suite` | Prompt-isolation checks on `data_block` |
| `monitor` | Audit-hook egress monitor and log capture |
| `metrics`, `stats` | Gates, tracked metrics, bootstrap CIs, McNemar |
| `card`, `config` | Eval card and provenance; live-model configuration |
