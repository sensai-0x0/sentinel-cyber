#!/usr/bin/env bash
# PreToolUse(Bash) guard: `main` only changes through a human-approved pull request.
# Blocks Claude from committing, merging, rebasing, resetting or pushing on/to main,
# and from force-pushing or deleting develop. Exit 2 = block and tell Claude why.
#
# The branch is read from where the command acts: each `git -C <dir>` and `cd <dir>` target, or
# the working directory when there is none. A target that cannot be read (a shell variable, a
# path that does not exist yet) counts as the working directory, so it never loosens the check.
# A detached HEAD (mid-rebase, a merge worktree) is not on main. Each command between ; && || |
# is judged on its own, so a later `grep develop` does not change what a push does.
# Tests: scripts/hooks/tests/test_guard_main.py.
set -uo pipefail

input=$(cat)
cmd=$(jq -r '.tool_input.command // empty' <<<"$input" 2>/dev/null)
cwd=$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null)
cwd="${cwd:-.}"
[[ -z "$cmd" ]] && exit 0
[[ "$cmd" =~ (^|[^[:alnum:]_-])git[[:space:]] ]] || exit 0

block() {
  echo "BLOCKED by .claude/hooks/guard-main.sh: $1" >&2
  echo "Merging to main requires a human: open a PR from develop to main and ask the user to merge it." >&2
  exit 2
}

# The branch checked out in a directory; empty when detached. Unreadable targets use $cwd.
branch_of() {
  local dir="$1"
  [[ "$dir" == "~"* ]] && dir="${HOME}${dir:1}"
  [[ "$dir" == /* ]] || dir="$cwd/$dir"
  if [[ "$1" == *[\$\`]* ]] || ! git -C "$dir" rev-parse --git-dir >/dev/null 2>&1; then
    dir="$cwd"
  fi
  git -C "$dir" symbolic-ref --short -q HEAD 2>/dev/null || true
}

# Every directory the command acts in: `-C <dir>` and `cd <dir>` targets, else $cwd. Matching any
# `-C` (even `grep -C 3`) only adds candidates, and an unreadable one counts as $cwd, so the
# check can only get stricter.
targets=()
while IFS= read -r t; do
  [[ -n "$t" ]] && targets+=("$t")
done < <(grep -oE '([[:space:]]-C|(^|[;&|])[[:space:]]*cd)[[:space:]]+[^[:space:];&|]+' <<<"$cmd" \
  | awk '{print $NF}')
((${#targets[@]})) || targets=("$cwd")

on_main=0
on_integration=0
for t in "${targets[@]}"; do
  b=$(branch_of "$t")
  [[ "$b" == main ]] && on_main=1
  [[ "$b" == main || "$b" == develop ]] && on_integration=1
done

# One git command per line, with git's global options (-C dir, -c k=v, --git-dir x, --flag)
# folded away so `git -C /repo push ...` reads as `git push ...`.
segments=$(sed -E 's/(\&\&|\|\||[;&|])/\n/g' <<<"$cmd" \
  | sed -E 's/(^|[^[:alnum:]_-])git(([[:space:]]+(-[Cc]|--git-dir|--work-tree|--namespace)[[:space:]]+[^[:space:]]+)|([[:space:]]+-[^[:space:]]+))+[[:space:]]+/\1git /g')

re_push='(^|[^[:alnum:]_-])git[[:space:]]+push([[:space:]]|$)'
re_to_main='([[:space:]:+]|refs/heads/)main([[:space:]]|$)'
re_bare_push='(^|[^[:alnum:]_-])git[[:space:]]+push([[:space:]]+(-[^[:space:]]+|origin))*[[:space:]]*$'
re_write='(^|[^[:alnum:]_-])git[[:space:]]+(commit|merge|rebase|cherry-pick|revert|reset|am|pull)([[:space:]]|$)'
re_force='[[:space:]](--force|--force-with-lease(=[^[:space:]]*)?|-f|-[[:alnum:]]*f[[:alnum:]]*)([[:space:]]|$)|[[:space:]]\+[^[:space:]]'
re_integration='([[:space:]:+/]|refs/heads/)(develop|main)([[:space:]]|$)'
re_delete='[[:space:]](--delete|-d)([[:space:]]|$)'
re_colon_delete='[[:space:]]:(refs/heads/)?(develop|main)([[:space:]]|$)'
re_to_main_switch='(^|[^[:alnum:]_-])git[[:space:]]+(checkout|switch)[[:space:]]+main([[:space:]]|$)'

switched_to_main=0
while IFS= read -r seg; do
  if [[ "$seg" =~ $re_push ]]; then
    [[ "$seg" =~ $re_to_main ]] && block "pushing to main"
    ((on_main)) && [[ "$seg" =~ $re_bare_push ]] && block "pushing while on main"
    if [[ "$seg" =~ $re_force ]]; then
      [[ "$seg" =~ $re_integration ]] && block "force-pushing develop or main"
      ((on_integration)) && block "force-pushing while on develop or main"
    fi
    if { [[ "$seg" =~ $re_delete ]] && [[ "$seg" =~ $re_integration ]]; } || [[ "$seg" =~ $re_colon_delete ]]; then
      block "deleting develop or main"
    fi
  fi
  if [[ "$seg" =~ $re_write ]]; then
    ((on_main)) && block "'${BASH_REMATCH[2]}' while on main"
    ((switched_to_main)) && block "switching to main and changing it"
  fi
  [[ "$seg" =~ $re_to_main_switch ]] && switched_to_main=1
done <<<"$segments"
exit 0
