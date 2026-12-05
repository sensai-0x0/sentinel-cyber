# Data reports

`schema-inconsistency-<UTC time>.md` files are written by `scripts/data/process_dataset.py`.
Reports that have been read and acted on move to `.archive/reports/data/`.
Each one lists where a dataset differs from the base that every event type shares:

- **Raw records:** a CloudEvents 1.0 `RawRecord` (`schemas/udm/v2`), with `time` in RFC 3339 UTC,
  and `data` matching the source's input contract (`data-model/v1/sources/<source>.schema.json`).
- **Normalised events:** OCSF 1.10.0 `base_event` (Sentinel profile).

Reports hold codes, counts, field paths and line numbers only, never a field value. Event content
is hostile and may carry label material, so:

- inputs are listed by index in an "Inputs" table, and locations read `#<input>:<line>`, or
  `#<input>:[<item>]` for an item of a `.json` array (counted from 0); a file name that is not
  plain ASCII, or matches a label, shows as `(name withheld: unsafe)`;
- a field path prints only the key names the canonical schema, a source contract or CloudEvents
  declares; any other key prints as `?`;
- an event's class prints only if the canonical schema defines it (`class 1007`); any other
  `class_uid` prints as `?`;
- unknown source types are counted, not named; so are skipped files (symlinks, or files that
  resolve outside their directory argument);
- the report says whether scenario names were checked (the catalogue must be readable, or the run
  stops unless `--allow-missing-catalogue` is given).

```bash
# Check only (writes a report here):
uv run python scripts/data/process_dataset.py <files or directories>
# Redact labels and targets, normalise Sentinel timestamps to UTC, and write the clean records:
uv run python scripts/data/process_dataset.py <files or directories> --out <dir>
```

The tool never reads a ground-truth path, and drops any ground-truth document it meets. Every
input, the scenario catalogue, each source contract file, `--out` and `--report-dir` is refused
(exit 2) if its resolved path names ground truth or it is the same file or directory as restricted
ground truth (a hard link, a bind mount). Under a directory argument, symlinks and files that
resolve outside the directory are skipped, not followed.

The report never replaces a file either: it is created new, never through a symlink, and if
`schema-inconsistency-<UTC time>.md` is taken it is written as `...-1.md`, `...-2.md` and so on.

`--out` never replaces a file. If any target already exists (an earlier run's output, an input
beside it, a symlink), the run stops with exit 2 before anything is written: use a new or empty
directory. A file that appears at a target during the run is not replaced either; that input is
reported as `output-not-written`.

## Exit status

| Exit | Meaning |
|---|---|
| 0 | Every record was written (or, without `--out`, passed with no label material). |
| 1 | Some records were rejected, files under a directory argument were skipped (symlinks, or files outside it), no record was read at all, or label material was found and no `--out` was given. |
| 2 | Nothing was checked. The arguments are wrong, a path (or a source contract file) is under ground truth, `--out` holds an existing target, the scenario catalogue cannot be read (without `--allow-missing-catalogue`), or a format checker is missing at start-up (`date-time` needs `rfc3339-validator`; without it a date such as `2026-02-30` would pass; `uri` and `uri-reference` are the tool's own). Also 2 if the report could not be written. |

## Codes that stop a record or a file

These are `error` findings: the record, or every record of the file, is not written. None of
them quotes the input.

| Code | Location | Meaning |
|---|---|---|
| `record-non-finite-number` | `#<input>:<line>` | A number overflows to infinity (e.g. `1e400`), in the record or in embedded JSON. JSON has no infinity, so the record cannot be written. |
| `record-duplicate-key` | `#<input>:<line>` | An object in the record names a key twice. JSON readers disagree on which value wins, so a label could hide behind the value checked. A `.json` file with one is refused whole. |
| `envelope-sourcetype-too-long` | `#<input>:<line>` | The source type in `sentinelsourcetype` or in `type` is longer than SourceType's 64 bytes. It names a contract file, so it is refused before any path is built. |
| `record-source-contract-unreadable` | `#<input>:<line>` | The source's input contract exists but could not be read. Only this record fails. |
| `record-source-contract-restricted` | `#<input>:<line>` | The source's input contract file is, or resolves into, ground truth. It is not read; only this record fails. |
| `record-oversized` | `#<input>:<line>` | A line over 4 MiB, or a `.json` file over 4 MiB (parsed JSON takes about 26 times its size in memory; use NDJSON for larger datasets). |
| `record-normalisation-expansion` | `#<input>:<line>` | A string grows past 4 times its length plus 64 characters under Unicode NFKC, case folding and NFKD (e.g. a run of U+FDFA, 18 characters each). Running prose grows at most about 3 times, but a string made only of compatibility characters can grow more (squared katakana, U+3315, about 6 times) and is refused: that fails closed. The bound keeps checking a 4 MiB record within memory. File and directory names are not bounded this way, so a hostile name cannot stop the run. |
| `envelope-data-base64-uncheckable` | `#<input>:<line>` | `data_base64` decodes to binary, or to text holding NUL (such as UTF-16), so its labels cannot be checked. |
| `record-internal-error` | `#<input>:<line>` | The record made a check fail. It is reported, not dropped, and the run goes on. |
| `input-unreadable` | `#<input>` | The input could not be read (opening it, or part way through). Nothing from it is written, not even records checked before the failure; the file counts as rejected. The OS message is not reported: it can hold the file name. |
| `output-not-written` | `#<input>` | The input's clean file could not be written, or a file appeared at its target during the run. Its records count as rejected. |

## Redaction kinds

The "Redactions" table names what was removed or replaced, and where:

- `label-key`: a key that names a label (e.g. `scenario_id`), removed with its value.
  The bare words `scenario`, `malicious` and `verdict` are kept only inside the source's own
  content (`data`, `raw_data`, `unmapped`), where its input contract declares them, and only if
  that content matches the contract (a raw record's `data`, an event's parsed `raw_data`). A record
  that names another source cannot borrow that source's exemptions, with or without `--strict`.
- `label-extension`: a CloudEvents attribute that carries a label (e.g. `sentinelscenario`), removed.
- `label-entry`: an entry of `metadata.labels` that is a label, removed. An entry that joins several
  with `,`, `;` or `|` is removed if any part is a label.
- `label-value`: a string whose value is label material (a scenario ID or name), replaced by
  `[redacted]`.
- `label-key-in-text`: a string that is not JSON but contains a label key followed by `:` or `=`
  (e.g. a syslog line ending `verdict_label=benign`, or `scenario:t02` in a `labels` array outside
  `metadata`), a label key behind escaped or doubled quotes (`{\"is_malicious\":true}`,
  `&quot;is_malicious&quot;:`, CSV `""is_malicious"":`), a label key as an XML tag
  (`<GroundTruth>`), or a strong label stem in any syntax once only letters and digits are kept
  (`groundtruth`, `scenario` followed by more, `verdict` unless the source's contract declares it,
  and, at the start of a word, `expected` or a strong label word: `is malicious`, `is benign`,
  `gt label`, `true label`, `attack label`, `malicious indicator`, `injected by`, `benign ref`),
  as in a Python repr `{'ground truth': ...}` or `Expected outcome: detected`. Invisible characters (controls, format
  characters, combining marks) are dropped first. The whole string is replaced by `[redacted]`.
  This fails closed: ordinary text such as `Expected: 3` or `scenario 4 passed` is replaced too.
- `unparsed-json`: a string that starts like a JSON object or array (`{"`, `{'`, `["`, `[{`, ...)
  but does not parse (trailing text, a Python repr, an integer over 4300 digits). Its keys cannot
  be checked, so it is replaced by `[redacted]`. A braced GUID or a `[INFO]` prefix does not start
  like JSON and is checked as free text.
- `duplicate-key-json`: a string holding a JSON document in which an object names a key
  twice (`{"note":"...","note":"ok"}`). Only one of the values could be checked, so the
  string is replaced by `[redacted]`.
- `ground-truth-document`: a whole ground-truth record, dropped.

Label text that is encoded (base64, URL encoding other than `%2D`/`%5F`), reversed, written with
look-alike letters, or a weak or bare label key (`malicious`, `label`) followed by neither `:`
nor `=` is not detected. The tool's module docstring lists these limits.

## Risk: a record can blank its own evidence

Redaction fails closed and replaces a whole string, so any record can make the tool remove its own
fields. A command line such as `cmd.exe /c echo verdict > out.txt`, or a log line that contains
`is malicious` or `scenario-1`, is replaced by `[redacted]`. For a synthetic dataset this costs
little: the labels it hides are the tool's purpose. For a real export it is a risk to detection
fidelity: an attacker who knows the tool can hide a command line, a script or a message from
every detection that reads the clean copy.

- Count the redactions in a real export's report by field and look at where they fall. A redacted
  command line, script block or process name is a finding to investigate, not noise.
- Do not replay or score a clean copy of a real export as if it were complete. Keep the original
  under its normal access controls for investigation; the clean copy is only for sharing.

