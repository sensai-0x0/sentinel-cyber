#!/usr/bin/env bash
# Fetch the pinned OCSF schema definitions to .cache/ocsf/<version>/ (git-ignored).
# Used by scripts/check_ocsf_profile.py to check the canonical model and data against OCSF.
# Bump OCSF_VERSION and OCSF_COMMIT together, deliberately (ADR 0006): the commit pins the
# tag's content, so a moved tag is detected rather than silently trusted.
set -euo pipefail
OCSF_VERSION="${OCSF_VERSION:-1.10.0}"
OCSF_COMMIT="${OCSF_COMMIT:-2d209039d9c476ab76e83fb58b6f99374d40a994}"
root="$(git rev-parse --show-toplevel)"
dest="$root/.cache/ocsf/$OCSF_VERSION"
if [[ -s "$dest/version.json" ]]; then echo "$dest"; exit 0; fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --branch "v$OCSF_VERSION" https://github.com/ocsf/ocsf-schema.git "$tmp/repo"
got="$(git -C "$tmp/repo" rev-parse HEAD)"
if [[ "$got" != "$OCSF_COMMIT" ]]; then
  echo "error: OCSF tag v$OCSF_VERSION is at $got, expected $OCSF_COMMIT" >&2
  exit 1
fi
rm -rf "$tmp/repo/.git"
mkdir -p "$(dirname "$dest")"
mv "$tmp/repo" "$dest"
echo "$dest"
