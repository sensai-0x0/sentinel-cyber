# Sentinel Synthetic Event Logs (retired)

> **Retired.** The ground truth for this dataset was committed to `main` in cebc853 and only
> untracked later, so its labels are public in git history. A detector could be tuned to them,
> knowingly or not, so the dataset no longer measures anything. Do not use it for evaluation.
> Regenerate a dataset with a new secret seed instead (see `simulator/AGENTS.md`, "Labels").

This archive contained 604,800 synthetic enterprise events representing seven simulated
days at an average of 1 event/second.

## Files
- `logs/events.jsonl`: detector-visible JSONL telemetry, one JSON object per line. Not tracked
  (over 100 MB).
- `metadata/dataset-manifest.json`: counts, distribution and SHA-256 digest. The seed and the
  scenario counts were removed: they are label material and never belong in a tracked file.
- `wazuh/ossec-agent-localfile.xml`: illustrative Wazuh Logcollector configuration.
- Ground truth: never tracked. It lives only on the restricted volume
  (`data/restricted_ground_truth/`), outside git.

## Safety and evaluation
All records, identities, resources and indicators are synthetic. Reserved documentation
IP ranges are used for examples. The event stream does not include scenario labels or
scenario references. Ground truth is joined only during offline evaluation, by the harness.

## Wazuh ingestion
Mount/copy `logs/events.jsonl` into the synthetic Wazuh agent and configure Logcollector
to read it as JSON. Confirm permissions and the exact Wazuh release configuration before
use. This dataset is a benchmark fixture, not an operational security feed.
