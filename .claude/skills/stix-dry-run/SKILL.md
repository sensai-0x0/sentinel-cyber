---
name: stix-dry-run
description: Show the exact STIX 2.1 bundle the OpenCTI publisher would send for a TriagedAlert, without contacting OpenCTI. Use to review the STIX mapping or debug a publishing issue.
argument-hint: "[path to TriagedAlert JSON; default schemas/examples/triaged-alert.v1.json]"
allowed-tools: Bash(uv run:*), Read
---

**Precondition:** the STIX mapper (planned: `sentinel_cti.stix.to_bundle(alert) -> stix2.Bundle`)
must exist. If not, say so and offer to have `opencti-integrator` build it. Do not hand-write a bundle
and present it as the mapper's output.

1. From `python/`, run `uv run python -m sentinel_cti.stix ${ARGUMENTS:-../schemas/examples/triaged-alert.v1.json}`.
2. Show the bundle, then a summary: objects by type, relationships (source → type → target),
   markings, author identity.
3. Check it against `.claude/rules/opencti.md`: deterministic IDs (run twice, the IDs must be
   identical), no Attack-Pattern objects created (only referenced), the default marking is
   present, and the Incident description carries the triage reasons.
