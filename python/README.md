# sentinel-cti

Python side of Sentinel: consumes `TriagedAlert` messages (see `../schemas/`) and
publishes them to OpenCTI as STIX 2.1 objects via `pycti`.

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy src
```
