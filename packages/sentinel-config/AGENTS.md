# AGENTS.md: packages/sentinel-config (the Python config library, ADR 0015)

One of the two places allowed to read the process environment (the other is
`crates/sentinel-config`). Services build their configuration through it and nothing else.

## Rules
`.agents/rules/python.md`, `security.md`, and ADR 0015 with its Amendment 1.
- The registry is package data (`src/sentinel_config/flags.json`), byte-identical to
  `schemas/config/v1/flags.json`. Change the schema file, then copy it here; a test and the
  flags gate both compare them.
- Evaluation is pinned by `schemas/config/v1/vectors.json`, which the Rust crate runs too.
  Never edit a vector to make this library pass; fix the library or raise the ADR question.
- No finding, log line, `repr`, error or summary may hold a value. Secrets live in `SecretStr`.
- Flag names come from the registry. Never spell a reserved or unregistered name as a string
  literal: the flags gate counts this package as shared code for every owner.
- `registry_extra` overlays stay in the private `_overlay` module, for tests only.
- No network I/O. `sentinel-udm` and `sentinel-core` never depend on this package.
