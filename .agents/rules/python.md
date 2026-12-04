---
paths:
  - "**/*.py"
  - "pyproject.toml"
  - "packages/*/pyproject.toml"
  - "threat-intel/connector/pyproject.toml"
  - "analysis/agents/pyproject.toml"
  - "shared/*/pyproject.toml"
---

# Python rules (uv workspace: sentinel-udm, sentinel-cti connector, sentinel-analysis agents)

## Tooling
- `uv` only. Add deps with `uv add`, dev deps with `uv add --dev`. Commit `uv.lock`.
  Never `pip install` into the project.
- One uv workspace at the repo root; members `packages/sentinel-udm`, `threat-intel/connector`,
  `analysis/agents`. Run tools from the root: `uv run --package <member> pytest`, `uv run ruff check .`,
  `uv run ruff format --check .`, `uv run mypy --strict <member>/src`. `scripts/verify.sh python` runs them all.
- The shared model lives only in `sentinel-udm`; the connector and the agents depend on it and never
  redefine its types.
- `pycti` is pinned with `==` and **must equal the OpenCTI platform version**. Upgrading it
  is a deliberate, paired change with the server, never a drive-by.

## Style
- Python 3.13. `from __future__ import annotations` in every module.
- `mypy --strict` passes. No `Any` in public signatures except for raw event bodies.
  `pycti` is untyped — wrap it in `client.py`/adapter modules so its `Any` does not spread.
- Pydantic v2 models for every boundary (wire contract, settings, OpenCTI payloads):
  `extra="forbid"`, `frozen=True`. Validate at the edge, trust inside.
- Settings come from `pydantic-settings` with `SecretStr` for tokens. Call
  `.get_secret_value()` only at the point of use.
- `pathlib`, f-strings, `StrEnum`, `match` where it clarifies. No mutable default args.
- Detection loops are `DetectionLoop(StrEnum)` with `INNER = "inner"`, `MIDDLE`, `OUTER`, equal to
  the Rust `as_str()` values (ADR 0010). Never `INNER_LOOP` or `InnerLoop`; a field is `detection_loop`.
- Logging via `logging` with `extra={...}` structured fields. Never `print`. Never log
  tokens or full event bodies.

## Errors
- No bare `except:` and no blind `except Exception:` (ruff `BLE`). Catch the specific
  pycti/requests errors, add context, and re-raise or dead-letter.
- Distinguish **retryable** (network, 5xx, OpenCTI lock contention) from **permanent**
  (validation, 4xx) failures. Retry the first with backoff; dead-letter the second.

## RabbitMQ (`pika`)
- Manual acks, `prefetch_count` from `bus.PREFETCH_COUNT`. Ack only after OpenCTI accepted
  the bundle. Retryable failure → `basic_nack(requeue=True)`; permanent → `basic_reject(requeue=False)`
  so the message dead-letters. Admission (`sentinel_cti.admission.admit`) checks the `x-udm-version` header, parses, runs `check_wire` and applies the origin policy before anything else.

## OpenCTI
- Follow `opencti.md` for STIX modelling, IDs and idempotency.
- Never call the live API from unit tests. Inject a fake client; mark live tests
  `@pytest.mark.integration`.

## Done means
`scripts/verify.sh python` passes: `uv sync --all-packages --locked`, `ruff check .`, `ruff format --check .`,
`mypy --strict <member>/src <member>/tests` per member, and `uv run --package <member> pytest` per member.
