# threat-intel/processed (git-ignored contents)

- `atomic/<observable_type>.txt`: compiled lookup sets for the atomic fingerprint layer.
- `published/<yyyy-mm-dd>/<incident-id>.stix.json`: the exact bundle sent to OpenCTI, for audit
  and to prove idempotency (re-publishing the same incident gives byte-identical IDs).
