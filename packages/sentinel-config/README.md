# sentinel-config

Python half of ADR 0015: one environment switch, one flag registry, secrets from files.

```python
from sentinel_config import OsOpener, evaluate, snapshot_from_process

result = evaluate("sentinel-cti", snapshot_from_process(), OsOpener())
for line in result.lines():
    ...  # log each finding; no line ever holds a value
if result.exit_code:
    raise SystemExit(result.exit_code)  # 78, EX_CONFIG
```

`python -m sentinel_config check --service <service>` prints the findings and the startup
summary and exits 0 or 78. Services read typed values through `SentinelSettings` subclasses
built with `build_settings`, whose only source is the evaluated snapshot.
