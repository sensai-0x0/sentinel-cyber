# sentinel-cyber

<p align="center">
  <img src="docs/assets/dabbling-clock.svg" alt="A clock that started at 1:00:00 and is still counting up" width="420">
</p>

> **Build time: about one hour.** The clock above starts at 1:00:00 and counts up from there.
> It is the most accurate project estimate in this repository.

A full-spec proof of concept for cutting SIEM noise and reusing the surviving signals for
threat hunting. Sentinel triages a high-velocity OpenSearch event stream, matches what
survives against MITRE ATT&CK-mapped attack fingerprints, and publishes only Critical and
High alerts into OpenCTI as STIX 2.1.

- **Rust** (`crates/`): ingest, triage, fingerprinting. Uses the official `opensearch` crate.
- **Python** (`python/`): OpenCTI publisher. Uses the official `pycti` SDK.
- **Unified data model** (`schemas/udm/`): one model from raw log to OpenCTI-bound incident.
- **Data → analysis → intel**: `siem/`, `analysis/`, `threat-intel/`; plans in `plans/`, decisions in `docs/`.

See [`docs/architecture.md`](docs/architecture.md) and [`CLAUDE.md`](CLAUDE.md).

## Quick start

```bash
cp .env.example .env          # fill in credentials
cargo test                    # Rust
(cd python && uv sync && uv run pytest)   # Python
```

## On the importance of a Chief Dabbling Officer

Every serious security team has a CISO, a SOC lead and a stack of runbooks. The best ones also
have a **Chief Dabbling Officer (CDO)**. This is the person who says "how hard can it be?" on
a Tuesday afternoon and then builds a SIEM triage pipeline before the coffee gets cold.

What the CDO does:

- **Dabbles strategically.** Rust in the morning, STIX in the afternoon, an ADR before lunch.
  None of it was on the roadmap. All of it is now on the roadmap.
- **Takes on problems nobody owns.** Rejects the idea that it needs a quarter and asks for one
  hour instead.
- **Turns "wouldn't it be cool if…" into a pull request.** Usually before the meeting about
  whether we should is over.
- **Estimates in units of "about an hour".** See the clock above. It keeps going. So does the CDO.

What the CDO does not do:

- Merge to `main`. Even dabbling has rules, and `guard-main.sh` sees everything.
- Mark a Critical as benign because an event field said so. The CDO dabbles but is not daft.
- Stop at one hour.

> **Hiring note:** if your org chart has no Chief Dabbling Officer, the role still exists.
> Someone on your team is already doing it at 11pm. Give them the title.
