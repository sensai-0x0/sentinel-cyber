# threat-intel/: the intel side

Everything that goes *to* or comes *from* OpenCTI.

```
threat-intel/
├── connector/           Python project sentinel-cti: admission + STIX publishing (pycti)
├── config/
│   ├── opencti.yaml     publishing: author identity, markings, confidence, STIX mapping, origin policy
│   └── feedback.yaml    what intel is pulled back to feed the fingerprint library
├── incoming/            intel arriving from OpenCTI (STIX 2.1 Indicator NDJSON)
│   └── synthetic/       hand-made intel for tests, committed
└── processed/           intel compiled for the pipeline, and receipts of what was published
```

Two directions:
1. **Publish** (analysis → OpenCTI): analysed incident bundles (`sentinel.analysed`) are admitted
   (high/critical only, integrity, origin policy, size limit) and become STIX 2.1 bundles via the
   pycti connector (`threat-intel/connector`, package `sentinel-cti`). A receipt of every bundle sent is kept in
   `processed/published/` for audit and idempotency checks.
2. **Feedback** (OpenCTI → fingerprints): indicators and attack patterns are pulled into
   `incoming/opencti/`, kept as STIX 2.1 `Indicator`s (the canonical intel type), and compiled into
   `processed/atomic/` lookup sets that the atomic fingerprint layer loads.

Real intel is TLP-marked and often TLP:AMBER, so `incoming/opencti/` and `processed/` are
git-ignored. Only `incoming/synthetic/` is committed.
