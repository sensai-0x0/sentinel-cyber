# siem/: the data side

Everything that comes *from* the SIEM, and what Sentinel turns it into before analysis.

```
siem/
├── config/              which normaliser handles each source (documentation)
│   └── sources.yaml         registry of source types → Rust normaliser (crates/sentinel-normalise)
├── incoming/            data as it arrives: CloudEvents RawRecords (+ expected OCSF events)
│   └── synthetic/           hand-made and generated test data, committed
│       ├── scenarios/<name>/    one labelled dataset per directory (see incoming/README.md)
│       └── adversarial/<name>/  evasion and injection scenarios (adversary-emulator)
└── processed/           pipeline output per run: events, findings, incident bundles, eval report
```

Flow (canonical model v2, ADR 0006): `RawRecord` (CloudEvents, source-native data) → normalise
(OCSF events + entities) → fingerprint (OCSF Detection Findings) → correlate (IncidentBundle with
an OCSF Incident Finding) → `processed/runs/<run-id>/`. Analysis then picks up the bundles (see `analysis/`).

The OpenSearch read settings (indices, paging, checkpoint) live in the `opensearch` section of
`sentineld`'s JSON configuration (plan 0007 §6.2, phase P9). The old `config/opensearch.yaml` was
retired: nothing read it.

Only `incoming/synthetic/` is committed. Real SIEM data never enters git (see `.gitignore`).
Validate anything here with:

```bash
cargo run -q -p sentinel-eval -- validate siem/incoming
```
