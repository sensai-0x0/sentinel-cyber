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

`--out` never replaces a file. If any target already exists (an earlier run's output, an input
beside it, a symlink), the run stops with exit 2 before anything is written: use a new or empty
directory. A file that appears at a target during the run is not replaced either; that input is
reported as `output-not-written`.

## Exit status

| Exit | Meaning |
|---|---|
| 0 | Every record was written (or, without `--out`, passed with no label material). |
| 1 | Some records were rejected, or label material was found and no `--out` was given. |
| 2 | Nothing was checked. The arguments are wrong, a path is under ground truth, `--out` holds an existing target, the scenario catalogue cannot be read (without `--allow-missing-catalogue`), or the `date-time` format checker is missing at start-up (install `rfc3339-validator`; without it a date such as `2026-02-30` would pass). |

## Codes that stop a record or a file

These are `error` findings: the record, or every record of the file, is not written. None of
them quotes the input.

| Code | Location | Meaning |
|---|---|---|
| `record-non-finite-number` | `#<input>:<line>` | A number overflows to infinity (e.g. `1e400`), in the record or in embedded JSON. JSON has no infinity, so the record cannot be written. |
| `envelope-sourcetype-too-long` | `#<input>:<line>` | The source type in `sentinelsourcetype` or in `type` is longer than SourceType's 64 bytes. It names a contract file, so it is refused before any path is built. |
| `record-source-contract-unreadable` | `#<input>:<line>` | The source's input contract exists but could not be read. Only this record fails. |
| `record-internal-error` | `#<input>:<line>` | The record made a check fail. It is reported, not dropped, and the run goes on. |
| `input-unreadable` | `#<input>` | The input could not be read (opening it, or part way through). Nothing from it is written, not even records checked before the failure; the file counts as rejected. The OS message is not reported: it can hold the file name. |
| `output-not-written` | `#<input>` | The input's clean file could not be written, or a file appeared at its target during the run. Its records count as rejected. |

## Redaction kinds

The "Redactions" table names what was removed or replaced, and where:

- `label-key`: a key that names a label (e.g. `scenario_id`), removed with its value.
- `label-extension`: a CloudEvents attribute that carries a label (e.g. `sentinelscenario`), removed.
- `label-entry`: an entry of `metadata.labels` that is a label, removed. An entry that joins several
  with `,`, `;` or `|` is removed if any part is a label.
- `label-value`: a string whose value is label material (a scenario ID or name), replaced by
  `[redacted]`.
- `label-key-in-text`: a string that is not JSON but contains a label key followed by `:` or `=`
  (e.g. a syslog line ending `verdict_label=benign`, or `scenario:t02` in a `labels` array outside
  `metadata`). The whole string is replaced by `[redacted]`. This fails closed: ordinary text such
  as `Expected: 3` is replaced too.
- `ground-truth-document`: a whole ground-truth record, dropped.

Label text that is encoded (base64, UTF-16, URL encoding other than `%2D`/`%5F`), reversed or
written with look-alike letters is not detected. The tool's module docstring lists these limits.
