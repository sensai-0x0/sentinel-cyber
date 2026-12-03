# threat-intel/: the intel side

Everything that goes *to* or comes *from* OpenCTI.

```
threat-intel/
├── config/
│   ├── opencti.yaml     publishing: author identity, markings, confidence, STIX mapping, origin policy
│   └── feedback.yaml    what intel is pulled back to feed the fingerprint library
├── incoming/            intel arriving from OpenCTI (UDM Indicator NDJSON)
│   └── synthetic/       hand-made intel for tests, committed
└── processed/           intel compiled for the pipeline, and receipts of what was published
```

Two directions:
1. **Publish** (analysis → OpenCTI): incidents become STIX 2.1 bundles via the pycti connector
   (`python/src/sentinel_cti`). A receipt of every bundle sent is kept in
   `processed/published/` for audit and idempotency checks.
2. **Feedback** (OpenCTI → fingerprints): indicators and attack patterns are pulled into
   `incoming/opencti/`, normalised to UDM `Indicator`, and compiled into
   `processed/atomic/` lookup sets that the atomic fingerprint layer loads.

Real intel is TLP-marked and often TLP:AMBER, so `incoming/opencti/` and `processed/` are
git-ignored. Only `incoming/synthetic/` is committed.
