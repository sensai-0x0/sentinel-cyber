#!/usr/bin/env bash
# Every quality gate in both languages. Exit non-zero if any fail.
# Usage: scripts/verify.sh [rust|python|data|all]   (default: all)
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

if [[ "$scope" == all || "$scope" == data ]]; then
  # Every committed UDM file conforms to the schema and every scenario is referentially intact.
  run "udm validate"     cargo run -q -p sentinel-eval -- validate schemas/udm/v1/examples siem/incoming threat-intel/incoming
  # Harness self-test: the golden incident must pass every gate against the reference scenario.
  golden=$(mktemp)
  jq -c . schemas/udm/v1/examples/incident.json > "$golden"
  run "harness golden"   cargo run -q -p sentinel-eval -- score --scenarios siem/incoming/synthetic/scenarios --predictions "$golden"
  rm -f "$golden"
  # Generated data is reproducible: regenerating the reference scenario changes nothing.
  run "synthetic repro"  bash -c 'python3 -I scripts/synthetic/reference_scenario.py >/dev/null && git diff --quiet -- siem/incoming/synthetic/scenarios/ws-to-dc-credential-theft schemas/udm/v1/examples'
fi

if ((${#failed[@]})); then
  echo; echo "FAILED: ${failed[*]}"; exit 1
fi
echo; echo "All gates passed."
