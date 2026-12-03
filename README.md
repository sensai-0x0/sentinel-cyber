# sentinel-cyber

A full-spec proof of concept for cutting SIEM noise and reusing the surviving signals for
threat hunting. Sentinel triages a high-velocity OpenSearch event stream, matches what
survives against MITRE ATT&CK-mapped attack fingerprints, and publishes only Critical and
High alerts into OpenCTI as STIX 2.1.

- **Rust** (`crates/`): ingest, triage, fingerprinting. Uses the official `opensearch` crate.
- **Python** (`python/`): OpenCTI publisher. Uses the official `pycti` SDK.
- **Contract** (`schemas/`): the versioned `TriagedAlert` both sides agree on.

See [`docs/architecture.md`](docs/architecture.md) and [`CLAUDE.md`](CLAUDE.md).

## Quick start

```bash
cp .env.example .env          # fill in credentials
cargo test                    # Rust
(cd python && uv sync && uv run pytest)   # Python
```
