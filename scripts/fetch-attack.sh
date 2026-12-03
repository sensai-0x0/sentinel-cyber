#!/usr/bin/env bash
# Download the pinned MITRE ATT&CK Enterprise STIX bundle to .cache/attack/ (git-ignored).
# Bump ATTACK_VERSION deliberately; fingerprints/README.md records the version they target.
set -euo pipefail
ATTACK_VERSION="${ATTACK_VERSION:-20.1}"
root="$(git rev-parse --show-toplevel)"
dest="$root/.cache/attack/enterprise-attack-$ATTACK_VERSION.json"
if [[ -s "$dest" ]]; then echo "$dest"; exit 0; fi
mkdir -p "$(dirname "$dest")"
curl -fsSL --retry 3 -o "$dest.tmp" \
  "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-$ATTACK_VERSION.json"
mv "$dest.tmp" "$dest"
echo "$dest"
