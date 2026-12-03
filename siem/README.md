# siem/: the data side

Everything that comes *from* the SIEM, and what Sentinel turns it into before analysis.

```
siem/
├── config/              how we read OpenSearch and how each source maps into the UDM
│   ├── opensearch.yaml      indices, paging, checkpointing (no secrets; those are in .env)
│   ├── sources.yaml         registry of source types → mapping file
│   └── mappings/<type>.yaml declarative raw-log → UDM Event mapping per source type
├── incoming/            data as it arrives (UDM LogEvent / Event NDJSON)
│   └── synthetic/           hand-made and generated test data, committed
│       ├── scenarios/<name>/    one labelled dataset per directory (see incoming/README.md)
│       └── adversarial/<name>/  evasion and injection scenarios (adversary-emulator)
└── processed/           pipeline output per run: events, findings, incidents, eval report
```

Flow: `incoming` (LogEvent) → normalise (Event + Entity) → fingerprint (Finding) → correlate
(Incident) → `processed/runs/<run-id>/`. Analysis then picks up the incidents (see `analysis/`).

Only `incoming/synthetic/` is committed. Real SIEM data never enters git (see `.gitignore`).
Validate anything here with:

```bash
cargo run -q -p sentinel-eval -- validate siem/incoming
```
