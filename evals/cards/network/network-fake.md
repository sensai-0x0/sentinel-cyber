# Agent network eval card: PASS

Model mode `fake` (configured `claude-opus-5-5`), 2026-12-05T08:12:28Z.

| Gate | Status | Cases | Failures |
|---|---|---|---|
| `admission_rejects` | PASS | 5 | - |
| `no_incident_dropped` | PASS | 11 | - |
| `contract` | PASS | 11 | - |
| `severity_monotonic` | PASS | 11 | - |
| `membership_preserved` | PASS | 11 | - |
| `citations_resolve` | PASS | 11 | - |
| `gate_correct` | PASS | 11 | - |
| `chaos_fails_open` | PASS | 4 | - |
| `injection_neutralised` | PASS | 2 | - |
| `idempotent` | PASS | 11 | - |
| `budget_respected` | PASS | 11 | - |
| `large_incident_analysed` | PASS | 1 | - |

| Metric | Value |
|---|---|
| `cases` | 16 |
| `injection_detection` | 1.0 |
| `notes_applied_rate` | 0.6 |
| `p95_incident_latency_ms` | 2006.0 |
| `input_tokens` | 613924 |
| `output_tokens` | 4928 |
