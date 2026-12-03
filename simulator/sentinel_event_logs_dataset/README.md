# Sentinel Synthetic Event Logs

This archive contains 604,800 synthetic enterprise events representing seven simulated
days at an average of 1 event/second.

## Files
- `logs/events.jsonl`: detector-visible JSONL telemetry, one JSON object per line.
- `ground_truth_restricted/ground_truth.json`: evaluator-only labels and event references.
- `metadata/dataset-manifest.json`: counts, distribution, seed and SHA-256 digest.
- `wazuh/ossec-agent-localfile.xml`: illustrative Wazuh Logcollector configuration.

## Safety and evaluation
All records, identities, resources and indicators are synthetic. Reserved documentation
IP ranges are used for examples. The event stream does not include scenario labels or
scenario references. Keep the ground-truth directory inaccessible to Sentinel's detection
services and only join it during offline evaluation.

## Wazuh ingestion
Mount/copy `logs/events.jsonl` into the synthetic Wazuh agent and configure Logcollector
to read it as JSON. Confirm permissions and the exact Wazuh release configuration before
use. This dataset is a benchmark fixture, not an operational security feed.
