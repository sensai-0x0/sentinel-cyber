---
name: verify
description: Run every quality gate for Sentinel in both languages (cargo fmt, clippy -D warnings, cargo test, ruff, ruff format, mypy --strict, pytest) and summarise failures with likely causes. Use before saying any change is done.
argument-hint: "[rust|python|all]"
allowed-tools: Bash(scripts/verify.sh:*), Read, Grep
---

Run `scripts/verify.sh $ARGUMENTS` (default `all`) from the repo root.

- All gates pass: say so in one line.
- Otherwise: for each failing gate, give the first real error (file:line), the likely cause,
  and the fix. Group related failures. Do not fix anything unless asked; this skill reports.
- Never suggest skipping, ignoring or loosening a test or lint as a fix.
