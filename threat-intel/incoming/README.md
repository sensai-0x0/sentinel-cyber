# threat-intel/incoming

UDM `Indicator` NDJSON. Values are normalised exactly like `Entity.key`, so an atomic match
is a plain equality check.

- `opencti/`: pulled from OpenCTI by the feedback job. Git-ignored, because it is real, TLP-marked intel.
- `synthetic/`: hand-made indicators for tests (origin `synthetic`, RFC 5737 / `.example` values).
  Scenario-specific intel can also live next to its scenario as `indicators.ndjson`.

Use `scripts/synthetic/udm_ids.py::stix_indicator_id(observable_type, value)` for IDs, then validate:
`cargo run -q -p sentinel-eval -- validate threat-intel/incoming`.
