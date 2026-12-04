#!/usr/bin/env bash
# PreToolUse(Bash) guard: no ground truth, label material, secrets or key files in git.
#   git commit  -> refuse --no-verify/-n; require the repo's git hooks (exact index check at
#                  commit time); check everything the command could commit (--pending).
#   git push    -> check every blob in commits not yet on a remote (--push), so a secret that
#                  was committed and later deleted is still caught.
#   git add -f  -> refuse: force-adding an ignored file needs a human.
# Fails closed: if the check cannot run for a commit or push, the command is blocked.
# Exit 2 = block and tell Claude why. Findings never include the matched text.
set -uo pipefail

input=$(cat)
block() {
  echo "BLOCKED by .claude/hooks/guard-sensitive.sh: $1" >&2
  exit 2
}

if ! command -v jq >/dev/null 2>&1; then
  grep -Eq 'git[^;&|]*[[:space:]](commit|push|add)([[:space:]]|$)' <<<"$input" \
    && block "jq is missing, so this git command cannot be checked"
  exit 0
fi
cmd=$(jq -r '.tool_input.command // empty' <<<"$input" 2>/dev/null)
cwd=$(jq -r '.cwd // empty' <<<"$input" 2>/dev/null)
[[ -z "$cmd" ]] && exit 0

# Fold git's global options (-C dir, -c k=v, --git-dir x, --flag) so `git -C /repo commit`
# reads as `git commit`; remember the last -C directory.
dir="${cwd:-.}"
if [[ "$cmd" =~ git[[:space:]]+(.*[[:space:]])?-C[[:space:]]+([^[:space:];&|]+) ]]; then
  dir="${BASH_REMATCH[2]}"
fi
norm=$(sed -E 's/(^|[^[:alnum:]_-])git(([[:space:]]+(-[Cc]|--git-dir|--work-tree|--namespace)[[:space:]]+[^[:space:]]+)|([[:space:]]+-[^[:space:]]+))+[[:space:]]+/\1git /g' <<<"$cmd")

has() { [[ "$norm" =~ (^|[^[:alnum:]_-])git[[:space:]]+$1([[:space:]]|$) ]]; }
has commit || has push || has add || exit 0

# A -C argument may be a shell variable or quoted text the hook cannot expand: fall back to the
# working directory, and block only if neither is a repository.
root=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null \
  || git -C "${cwd:-.}" rev-parse --show-toplevel 2>/dev/null) \
  || block "cannot find the git repository for this command"
check="$root/scripts/check_sensitive.py"
[[ -f "$check" ]] || block "scripts/check_sensitive.py is missing"

# Regexes live in variables: `;&|` inside a bracket expression is not valid inline in [[ =~ ]].
re_force_add='git[[:space:]]+add[^;&|]*[[:space:]](-f|--force|-[[:alnum:]]*f[[:alnum:]]*)([[:space:]]|$)'
re_no_verify='git[[:space:]]+commit[^;&|]*[[:space:]](--no-verify|-n|-[[:alnum:]]*n[[:alnum:]]*)([[:space:]]|$)'

if has add && [[ "$norm" =~ $re_force_add ]]; then
  block "force-adding ignored files; ignored paths hold labels, keys and env files. Ask the user."
fi

if has commit; then
  if [[ "$norm" =~ $re_no_verify ]]; then
    block "skipping commit hooks (--no-verify/-n); fix the commit instead"
  fi
  hooks=$(git -C "$root" config --get core.hooksPath || true)
  # The configured hooks must be this checkout's: relative `scripts/git-hooks` (resolved per
  # worktree), or any directory whose pre-commit and pre-push are byte-identical to this
  # checkout's (worktree tooling may set the main checkout's absolute path).
  [[ -n "$hooks" && "$hooks" != /* ]] && hooks="$root/$hooks"
  hooks_ok=1
  for h in pre-commit pre-push; do
    [[ -x "$hooks/$h" ]] && cmp -s "$hooks/$h" "$root/scripts/git-hooks/$h" || hooks_ok=0
  done
  (( hooks_ok )) \
    || block "the repo's git hooks are not enabled. Run: git -C $root config core.hooksPath scripts/git-hooks"
  out=$(cd "$root" && python3 -I scripts/check_sensitive.py --pending 2>&1) || block "$out"
fi

if has push; then
  out=$(cd "$root" && python3 -I scripts/check_sensitive.py --push 2>&1) || block "$out"
fi
exit 0
