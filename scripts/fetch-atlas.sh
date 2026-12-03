#!/usr/bin/env bash
# Download the pinned MITRE ATLAS release (AI-system adversary TTPs) to .cache/atlas/ (git-ignored).
# ATLAS v6 distributes YAML; the release is pinned by name AND sha256 so a changed file is
# detected rather than silently trusted. Bump ATLAS_VERSION and ATLAS_SHA256 together (ADR 0007).
set -euo pipefail
ATLAS_VERSION="${ATLAS_VERSION:-2026.11}"
ATLAS_SHA256="${ATLAS_SHA256:-e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce}"
root="$(git rev-parse --show-toplevel)"
dest="$root/.cache/atlas/ATLAS-$ATLAS_VERSION.yaml"
json="${dest%.yaml}.json"
if [[ -s "$json" ]]; then echo "$json"; exit 0; fi
if [[ -s "$dest" ]]; then rm -f "$dest"; fi  # re-verify the YAML if the JSON is missing
mkdir -p "$(dirname "$dest")"
curl -fsSL --retry 3 -o "$dest.tmp" \
  "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-$ATLAS_VERSION.yaml"
got="$(sha256sum "$dest.tmp" | cut -d' ' -f1)"
if [[ "$got" != "$ATLAS_SHA256" ]]; then
  rm -f "$dest.tmp"
  echo "error: ATLAS-$ATLAS_VERSION.yaml sha256 is $got, expected $ATLAS_SHA256" >&2
  exit 1
fi
mv "$dest.tmp" "$dest"
# One-off conversion so scripts/atlas_lookup.py stays stdlib-only. safe_load: no object construction.
uv run --quiet --no-project --with 'pyyaml>=6' python -I -c '
import json, sys, yaml
with open(sys.argv[1], encoding="utf-8") as f:
    data = yaml.safe_load(f)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(data, f, default=str)
' "$dest" "$json"
echo "$json"
