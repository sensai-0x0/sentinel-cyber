---
name: release-pr
description: Open (or update) a pull request from develop to main for a human to review and merge. Never merges.
disable-model-invocation: true
allowed-tools: Read, Bash(git:*), Bash(gh api:*), Bash(scripts/verify.sh:*)
---

# /release-pr: propose develop → main for human review

Merging to `main` always requires a human. This skill only prepares the PR.

1. `git fetch origin main develop`. If `git rev-list --count origin/main..origin/develop` is 0: report "nothing to release" and stop.
2. `git switch develop && git merge --ff-only origin/develop`, then run `scripts/verify.sh`. If it fails, stop and report; do not open a PR for red code.
3. Collect the changes: `git log --no-merges --format='- %s (%h)' origin/main..origin/develop`, grouped by type (feat, fix, …).
4. Check for an open PR: `gh api "repos/{owner}/{repo}/pulls?state=open&head={owner}:develop&base=main"`.
   - If one exists: update its body with `gh api -X PATCH repos/{owner}/{repo}/pulls/<n> -f body=...`.
   - Otherwise create one: `gh api repos/{owner}/{repo}/pulls -f head=develop -f base=main -f title="Release: <date>" -f body=...`.
   Get `{owner}/{repo}` from `git remote get-url origin`. If the repo has a PR template, follow its headings.
5. The body has: Summary, Changes (grouped list), Gates (verify output summary), Reviewer verdicts
   seen in the merge commits, Risks/rollout notes (contract version, bus topology, pycti↔OpenCTI version).
6. Report the PR URL. **Do not merge, approve, or enable auto-merge.** Tell the user it is waiting for their review.
