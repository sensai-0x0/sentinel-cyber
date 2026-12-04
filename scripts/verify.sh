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
  # uv workspace at the root (members: sentinel-udm, sentinel-cti, sentinel-analysis).
  run "uv sync"      uv sync --quiet --all-packages --locked
  # Lint the workspace members only. simulator/ is a separate project (own pyproject.toml and ruff
  # config) imported ahead of its refactor; it joins these gates when it joins the workspace.
  members=(packages/sentinel-udm threat-intel/connector analysis/agents)
  run "ruff check"   uv run --quiet ruff check "${members[@]}"
  run "ruff format"  uv run --quiet ruff format --check "${members[@]}"
  # mypy one member at a time: each member has tests/conftest.py, and module names would clash.
  for m in "${members[@]}"; do
    run "mypy ${m##*/}" uv run --quiet mypy --strict "$m/src" "$m/tests"
  done
  run "pytest udm"      uv run --quiet --package sentinel-udm      pytest -q packages/sentinel-udm
  run "pytest cti"      uv run --quiet --package sentinel-cti      pytest -q -m "not integration" threat-intel/connector
  run "pytest analysis" uv run --quiet --package sentinel-analysis pytest -q analysis/agents
  # simulator/ is its own uv project (own lockfile, ruff and mypy config), so its gates run from
  # that directory rather than through the root workspace.
  sim() { (cd simulator && uv run --quiet --locked "$@"); }
  run "simulator sync"   bash -c 'cd simulator && uv sync --quiet --locked'
  run "simulator ruff"   sim ruff check emitter tests
  run "simulator format" sim ruff format --check emitter tests
  run "simulator mypy"   sim mypy emitter tests
  run "simulator pytest" sim pytest -q -m "not integration"
fi

if [[ "$scope" == all || "$scope" == data ]]; then
  v2=schemas/udm/v2
  scn=siem/incoming/synthetic/scenarios
  # No ground truth, label material (seeds, scenario times, indicators), secrets or key files in git.
  run "sensitive data"   python3 -I scripts/check_sensitive.py
  # Every committed canonical-model file conforms to the schema; every scenario and bundle is
  # referentially intact (integrity v2).
  run "udm validate"     cargo run -q -p sentinel-eval -- validate "$v2/examples" siem/incoming threat-intel/incoming
  # The model and data use only real OCSF 1.10.0 classes, attributes and enum values.
  run "ocsf drift"       bash -c 'scripts/fetch-ocsf.sh >/dev/null && python3 -I scripts/check_ocsf_profile.py'
  # Harness self-test: the golden incident bundle must pass every gate against the reference scenario.
  golden=$(mktemp)
  jq -c . "$v2/examples/incident-bundle.json" > "$golden"
  run "harness golden"   cargo run -q -p sentinel-eval -- score --scenarios "$scn" --predictions "$golden"
  rm -f "$golden"
  # Regenerating the reference scenario reproduces the files on disk byte for byte.
  repro() {
    local before after
    before=$(find "$scn/ws-to-dc-credential-theft" "$v2/examples" -type f -print0 | sort -z | xargs -0 sha256sum)
    python3 -I scripts/synthetic/reference_scenario.py >/dev/null || return 1
    after=$(find "$scn/ws-to-dc-credential-theft" "$v2/examples" -type f -print0 | sort -z | xargs -0 sha256sum)
    [[ "$before" == "$after" ]] || { diff <(echo "$before") <(echo "$after"); return 1; }
  }
  run "synthetic repro"  repro
fi

if ((${#failed[@]})); then
  echo; echo "FAILED: ${failed[*]}"; exit 1
fi
echo; echo "All gates passed."
