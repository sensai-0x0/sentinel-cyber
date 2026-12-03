# siem/processed: pipeline output

One directory per run, git-ignored:

```
runs/<run-id>/
├── events.ndjson      normalised Events (with triage)
├── entities.ndjson
├── findings.ndjson
├── incidents.ndjson   Incidents (all severities; only high/critical are forwarded)
├── dead-letter.ndjson inputs that could not be processed, each with a reason
└── report.json        sentinel-eval score report, when the run was against scenarios
```

`checkpoints.json` holds OpenSearch read positions. Also git-ignored.
