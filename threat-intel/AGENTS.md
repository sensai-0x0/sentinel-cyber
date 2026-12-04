# AGENTS.md: threat-intel/ (OpenCTI connector and intel feedback)

The intel side. The connector (`threat-intel/connector/`, package `sentinel-cti`) consumes
analysed incident bundles from `sentinel.analysed` on RabbitMQ, **admits** them (format version,
integrity, origin policy, high or critical only) and publishes STIX 2.1 to OpenCTI through
`pycti`. The feedback job pulls indicators back into `incoming/` for the atomic fingerprint layer.
That pull-back is the outer loop (ADR 0010): it proposes intel, and `config/feedback.yaml` is its admission config (job planned).

```
threat-intel/
├── config/      opencti.yaml (publishing), feedback.yaml (pull-back)
├── connector/   Python project sentinel-cti
├── incoming/    indicators (STIX 2.1 / canonical); real intel is git-ignored
└── processed/   compiled lookup sets and receipts of published bundles (git-ignored)
```

## Rules
Read `.agents/rules/opencti.md`, `python.md`, `security.md`, `ai-security.md` (model output reaching OpenCTI),
and `wire-contract.md`. Deployment and platform settings: `plans/0005-opencti-configuration.md`.
- `pycti` == the OpenCTI server version. Run as a connector (`send_stix2_bundle`).
- Deterministic STIX IDs; re-sends upsert. Every member of the incident is represented in the bundle.
- `origin: synthetic` is refused unless `OPENCTI_ALLOW_SYNTHETIC=true` and the target is a test instance.
- Real intel is TLP-marked: never commit it, and never log it.
- It runs on its own Docker network (`intel`) with RabbitMQ and OpenCTI only.

## Done
`scripts/verify.sh python` (ruff, mypy strict, pytest for `sentinel-cti`).
