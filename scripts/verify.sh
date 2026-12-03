#!/usr/bin/env bash
# Every quality gate in both languages. Exit non-zero if any fail.
# Usage: scripts/verify.sh [rust|python|all]   (default: all)
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

scope="${1:-all}"
failed=()

run() {
  local name="$1"; shift
  printf '▶ %-22s' "$name"
  if out=$("$@" 2>&1); then
    echo "ok"
  else
    echo "FAIL"
    echo "$out" | tail -40 | sed 's/^/    /'
    failed+=("$name")
  fi
}

if [[ "$scope" == all || "$scope" == rust ]]; then
  run "cargo fmt"    cargo fmt --all --check
  run "cargo clippy" cargo clippy --all-targets --quiet -- -D warnings
  run "cargo test"   cargo test --quiet
fi

if [[ "$scope" == all || "$scope" == python ]]; then
  pushd python >/dev/null || exit 1
  run "uv sync"      uv sync --quiet
  run "ruff check"   uv run --quiet ruff check .
  run "ruff format"  uv run --quiet ruff format --check .
  run "mypy"         uv run --quiet mypy src tests
  run "pytest"       uv run --quiet pytest -q -m "not integration"
  popd >/dev/null || exit 1
fi

if ((${#failed[@]})); then
  echo; echo "FAILED: ${failed[*]}"; exit 1
fi
echo; echo "All gates passed."
