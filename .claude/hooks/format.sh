#!/usr/bin/env bash
# PostToolUse hook: format the file Claude just wrote so diffs stay clean.
# Never fails the tool call — formatting is best-effort, CI is the gate.
set -uo pipefail

file=$(jq -r '.tool_input.file_path // empty' 2>/dev/null)
[[ -z "$file" || ! -f "$file" ]] && exit 0

case "$file" in
  *.rs)
    command -v rustfmt >/dev/null && rustfmt --edition 2024 --quiet "$file" 2>/dev/null
    ;;
  *.py)
    command -v uv >/dev/null && (cd "$CLAUDE_PROJECT_DIR" && uv run --quiet --frozen --no-sync ruff format --quiet "$file" 2>/dev/null)
    ;;
esac
exit 0
