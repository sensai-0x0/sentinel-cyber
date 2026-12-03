#!/usr/bin/env bash
# PostToolUse(Write|Edit): validate UDM data the moment Claude writes it.
# - Any .json/.ndjson under siem/, threat-intel/ or schemas/udm/ is schema-checked.
# - Inside a scenario directory whose scenario.json and all listed files exist, the whole
#   scenario is checked for referential integrity too.
# Exit 2 feeds the problems back to Claude so it fixes them before moving on.
set -uo pipefail

root="${CLAUDE_PROJECT_DIR:-$(git rev-parse --show-toplevel 2>/dev/null)}"
file=$(jq -r '.tool_input.file_path // empty' 2>/dev/null)
[[ -z "$file" || ! -f "$file" ]] && exit 0
case "$file" in *.json|*.ndjson) ;; *) exit 0 ;; esac
rel="${file#"$root"/}"
case "$rel" in siem/*|threat-intel/*|schemas/udm/*) ;; *) exit 0 ;; esac
[[ "$rel" == *.schema.json ]] && exit 0

target="$file"
dir=$(dirname "$file")
while [[ "$dir" == "$root"/* ]]; do
  if [[ -f "$dir/scenario.json" ]]; then
    complete=1
    while IFS= read -r f; do
      [[ -n "$f" && ! -f "$dir/$f" ]] && complete=0
    done < <(jq -r '.files // {} | .[]' "$dir/scenario.json" 2>/dev/null)
    [[ $complete == 1 ]] && target="$dir"
    break
  fi
  dir=$(dirname "$dir")
done

if ! (cd "$root" && cargo build -q -p sentinel-eval 2>/dev/null); then
  echo "validate-data hook: could not build sentinel-eval; data not validated" >&2
  exit 1
fi
if out=$("$root/target/debug/sentinel-eval" validate "$target" 2>&1); then
  exit 0
fi
{
  echo "UDM validation failed for ${target#"$root"/}:"
  echo "$out" | tail -40
  echo "Fix the data (see siem/incoming/README.md and schemas/udm/v1/udm.schema.json)."
} >&2
exit 2
