#!/usr/bin/env bash
# PreToolUse(Bash) guard: no ground truth, label material, secrets or key files in a commit.
# On commit it runs before the command, so it checks everything the command could commit: the index,
# changed tracked files and untracked files that are not ignored (`--pending`). The git
# pre-commit hook (scripts/git-hooks/pre-commit) checks the exact index at commit time.
# Exit 2 = block and tell Claude why. Findings never include the matched text.
set -uo pipefail

input=$(cat)
cmd=$(jq -r '.tool_input.command // empty' <<<"$input" 2>/dev/null)
cwd=$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null)
[[ -z "$cmd" ]] && exit 0
[[ "$cmd" =~ (^|[^[:alnum:]_-])git([[:space:]]+-[^[:space:]]+)*[[:space:]]+(commit|push)([[:space:]]|$) ]] || exit 0
# A commit can pick up anything pending; a push publishes what is already tracked.
mode=--pending
[[ "${BASH_REMATCH[3]}" == push ]] && mode=

root=$(git -C "${cwd:-.}" rev-parse --show-toplevel 2>/dev/null) || exit 0
[[ -f "$root/scripts/check_sensitive.py" ]] || exit 0
if ! out=$(cd "$root" && python3 -I scripts/check_sensitive.py $mode 2>&1); then
  echo "BLOCKED by .claude/hooks/guard-sensitive.sh:" >&2
  echo "$out" >&2
  exit 2
fi
exit 0
