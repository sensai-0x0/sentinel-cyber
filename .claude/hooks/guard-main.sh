#!/usr/bin/env bash
# PreToolUse(Bash) guard: `main` only changes through a human-approved pull request.
# Blocks Claude from committing, merging, rebasing, resetting or pushing on/to main,
# and from force-pushing or deleting develop. Exit 2 = block and tell Claude why.
set -uo pipefail

input=$(cat)
cmd=$(jq -r '.tool_input.command // empty' <<<"$input" 2>/dev/null)
cwd=$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null)
[[ -z "$cmd" ]] && exit 0
[[ "$cmd" =~ (^|[^[:alnum:]_-])git[[:space:]] ]] || exit 0

# Fold git's global options (-C dir, -c k=v, --git-dir x, --flag) so `git -C /repo push ...`
# is matched like `git push ...`; the branch is read from the last -C directory, if any.
dir="${cwd:-.}"
if [[ "$cmd" =~ git[[:space:]]+(.*[[:space:]])?-C[[:space:]]+([^[:space:];&|]+) ]]; then
  dir="${BASH_REMATCH[2]}"
fi
cmd=$(sed -E 's/(^|[^[:alnum:]_-])git(([[:space:]]+(-[Cc]|--git-dir|--work-tree|--namespace)[[:space:]]+[^[:space:]]+)|([[:space:]]+-[^[:space:]]+))+[[:space:]]+/\1git /g' <<<"$cmd")

branch=$(git -C "$dir" symbolic-ref --short -q HEAD 2>/dev/null \
  || git -C "${cwd:-.}" symbolic-ref --short -q HEAD 2>/dev/null || true)

block() {
  echo "BLOCKED by .claude/hooks/guard-main.sh: $1" >&2
  echo "Merging to main requires a human: open a PR from develop to main and ask the user to merge it." >&2
  exit 2
}

# Any push whose destination is main (main, :main, HEAD:main, refs/heads/main, +main).
if [[ "$cmd" =~ git([[:space:]]+-[^[:space:]]+)*[[:space:]]+push([^;&|]*)([[:space:]:+]|refs/heads/)main([[:space:];&|]|$) ]]; then
  block "pushing to main"
fi
# Bare `git push` while on main.
if [[ "$branch" == main && "$cmd" =~ git[[:space:]]+push([[:space:]]+(-u|--set-upstream|origin))*[[:space:]]*($|[;&|]) ]]; then
  block "pushing while on main"
fi
# Writing history while on main.
if [[ "$branch" == main && "$cmd" =~ git[[:space:]]+(commit|merge|rebase|cherry-pick|revert|reset|am|pull)([[:space:]]|$) ]]; then
  block "'${BASH_REMATCH[1]}' while on main"
fi
# Switching to main and writing in the same command.
if [[ "$cmd" =~ git[[:space:]]+(checkout|switch)[[:space:]]+main([[:space:]]|$).*git[[:space:]]+(commit|merge|rebase|cherry-pick|reset|pull) ]]; then
  block "switching to main and changing it"
fi
# Never rewrite or delete the integration branches.
if [[ "$cmd" =~ git[[:space:]]+push.*(--force|-f([[:space:]]|$)|--force-with-lease) ]] && [[ "$cmd" =~ (develop|main) ]]; then
  block "force-pushing develop or main"
fi
if [[ "$cmd" =~ git[[:space:]]+push.*(--delete|[[:space:]]-d[[:space:]]).*[[:space:]](origin/)?(develop|main)([[:space:]]|$) ]] \
  || [[ "$cmd" =~ git[[:space:]]+push.*[[:space:]]:(develop|main)([[:space:]]|$) ]]; then
  block "deleting develop or main"
fi
exit 0
