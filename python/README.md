# sentinel-cti

Python side of Sentinel: consumes UDM `WireIncident` messages (`../schemas/udm/v1/`, ADR 0003)
from RabbitMQ, admits them (`x-udm-version` header, schema, integrity, origin policy) and
publishes them to OpenCTI as STIX 2.1 objects via `pycti`.

| Module | What |
|---|---|
| `sentinel_cti.udm` | Pydantic mirror of `udm.schema.json` |
| `sentinel_cti.ids` | Deterministic UUIDv5 IDs (same as `scripts/synthetic/udm_ids.py` and Rust) |
| `sentinel_cti.integrity` | `check_integrity` / `check_wire`: the completeness invariant |
| `sentinel_cti.admission` | `admit(body, headers, settings)`: accept or dead-letter with a reason |

Synthetic data is rejected unless `OPENCTI_ALLOW_SYNTHETIC=true` (test instances only).

```bash
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy src tests && uv run pytest
```
