# Data reports

`schema-inconsistency-<UTC time>.md` files are written by `scripts/data/process_dataset.py`.
Each one lists where a dataset differs from the base that every event type shares:

- **Raw records:** a CloudEvents 1.0 `RawRecord` (`schemas/udm/v2`), with `time` in RFC 3339 UTC,
  and `data` matching the source's input contract (`data-model/v1/sources/<source>.schema.json`).
- **Normalised events:** OCSF 1.10.0 `base_event` (Sentinel profile).

Reports hold codes, counts, field paths and line numbers only, never a field value. Event content
is hostile and may carry label material, so:

- inputs are listed by index in an "Inputs" table, and locations read `#<input>:<line>`; a file
  name that is not plain ASCII, or matches a label, shows as `(name withheld: unsafe)`;
- a field path prints only the key names the canonical schema, a source contract or CloudEvents
  declares; any other key prints as `?`;
- unknown source types are counted, not named;
- the report says whether scenario names were checked (the catalogue must be readable, or the run
  stops unless `--allow-missing-catalogue` is given).

```bash
# Check only (writes a report here):
uv run python scripts/data/process_dataset.py <files or directories>
# Redact labels and targets, normalise Sentinel timestamps to UTC, and write the clean records:
uv run python scripts/data/process_dataset.py <files or directories> --out <dir>
```

The tool never reads a ground-truth path, and drops any ground-truth document it meets.
