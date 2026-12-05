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
  # First: the rustc and cargo on PATH are the release rust-toolchain.toml pins. A different
  # release (Homebrew's ignores the pin) brings different lints, so say that before clippy fails.
  toolchain() {
    uv run --quiet ruff check scripts/toolchain \
      && uv run --quiet ruff format --check scripts/toolchain \
      && uv run --quiet mypy --strict scripts/toolchain/check_toolchain.py scripts/toolchain/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/toolchain/tests \
      && python3 -I scripts/toolchain/check_toolchain.py
  }
  run "rust toolchain" toolchain
  run "cargo fmt"    cargo fmt --all --check
  run "cargo clippy" cargo clippy --locked --all-targets --quiet -- -D warnings
  run "cargo test"   cargo test --locked --quiet
fi

if [[ "$scope" == all || "$scope" == python ]]; then
  # uv workspace at the root (members: sentinel-udm, sentinel-amqp, sentinel-config, sentinel-cti,
  # sentinel-analysis, sentinel-analysis-service, sentinel-obs, sentinel-log; sentinel-log is built
  # from Rust by maturin during the sync).
  run "uv sync"      uv sync --quiet --all-packages --locked
  # Lint the workspace members only. simulator/ is a separate project (own pyproject.toml and ruff
  # config) imported ahead of its refactor; it joins these gates when it joins the workspace.
  members=(packages/sentinel-udm packages/sentinel-amqp packages/sentinel-config
    threat-intel/connector analysis/agents analysis/service analysis/evals observability)
  py_dirs=("${members[@]}" shared/log-normalizer/python)
  run "ruff check"   uv run --quiet ruff check "${py_dirs[@]}"
  run "ruff format"  uv run --quiet ruff format --check "${py_dirs[@]}"
  # mypy one member at a time: each member has tests/conftest.py, and module names would clash.
  for m in "${members[@]}"; do
    run "mypy ${m##*/}" uv run --quiet mypy --strict "$m/src" "$m/tests"
  done
  # sentinel-log keeps its Python beside the Rust crate (python/), so its paths differ.
  run "mypy log"     uv run --quiet mypy --strict shared/log-normalizer/python/sentinel_log shared/log-normalizer/python/tests
  run "pytest udm"      uv run --quiet --package sentinel-udm      pytest -q packages/sentinel-udm
  run "pytest config"   uv run --quiet --package sentinel-config   pytest -q packages/sentinel-config
  run "pytest cti"      uv run --quiet --package sentinel-cti      pytest -q -m "not integration" threat-intel/connector
  run "pytest amqp"     uv run --quiet --package sentinel-amqp     pytest -q -m "not integration" packages/sentinel-amqp
  run "pytest analysis" uv run --quiet --package sentinel-analysis pytest -q analysis/agents
  # The agent network's service edge; its tests include the network evals (every gate on the fake
  # model). The real-broker run is scripts/poc/analysis-bus-e2e.sh (needs Docker).
  run "pytest analysis-service" uv run --quiet --package sentinel-analysis-service pytest -q -m "not integration" analysis/service
  # The agent eval harness's own tests, including the eval of the eval (broken stubs must fail).
  # The offline eval itself runs through /eval-agents; it joins these gates once it passes.
  run "pytest evals"    uv run --quiet --package sentinel-agent-evals pytest -q analysis/evals
  run "pytest obs"      uv run --quiet --package sentinel-obs      pytest -q observability
  # The shared log normaliser through its Python binding: the same vectors the Rust tests run.
  run "pytest log"      uv run --quiet --package sentinel-log      pytest -q shared/log-normalizer/python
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
  # The Claude Code guard hooks: main only through a human-merged PR, develop never rewritten.
  hooks() {
    uv run --quiet ruff check scripts/hooks \
      && uv run --quiet ruff format --check scripts/hooks \
      && uv run --quiet mypy --strict scripts/hooks/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/hooks/tests
  }
  run "guard hooks"      hooks
  # The agent network's fixture bundles regenerate byte for byte (and stay closed under reference).
  fixtures() {
    local tmp rc
    tmp=$(mktemp -d)
    uv run --quiet python scripts/synthetic/analysis_fixtures.py --out "$tmp" \
      && diff -r analysis/fixtures/bundles "$tmp"
    rc=$?
    rm -rf "$tmp"
    return $rc
  }
  run "analysis fixtures" fixtures
  # Dataset processing (redact labels, UTC, CloudEvents + OCSF base): its own tests, and the
  # committed reference scenario passes through it with nothing rejected.
  dataset() {
    local tmp rc
    tmp=$(mktemp -d)
    uv run --quiet ruff check scripts/data \
      && uv run --quiet ruff format --check scripts/data \
      && uv run --quiet mypy --strict scripts/data/process_dataset.py \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/data/tests \
      && uv run --quiet python scripts/data/process_dataset.py "$scn" --out "$tmp/out" --report-dir "$tmp" >/dev/null
    rc=$?
    rm -rf "${tmp:?}"
    return $rc
  }
  run "dataset tools"    dataset
  # data-model/v1 (plan 0006): every vector matches its source contract, and every mapping path,
  # enum and caption exists in the pinned OCSF 1.10.0.
  # Fingerprint rules (plan 0007 section 4.4): JSON, each valid against fingerprints/rule.schema.json,
  # checked against the pinned ATT&CK, ATLAS and OCSF releases, version-locked and covered.
  fingerprints() {
    scripts/fetch-attack.sh >/dev/null && scripts/fetch-atlas.sh >/dev/null && scripts/fetch-ocsf.sh >/dev/null \
      && uv run --quiet ruff check scripts/fingerprints \
      && uv run --quiet ruff format --check scripts/fingerprints \
      && uv run --quiet mypy --strict scripts/fingerprints/check_rules.py scripts/fingerprints/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/fingerprints/tests \
      && uv run --quiet python scripts/fingerprints/check_rules.py
  }
  run "fingerprints"     fingerprints
  # One name per detection loop, spelled per language (ADR 0010): inner, middle, outer.
  loops() {
    uv run --quiet ruff check scripts/vocabulary \
      && uv run --quiet ruff format --check scripts/vocabulary \
      && uv run --quiet mypy --strict scripts/vocabulary/check_loops.py scripts/vocabulary/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/vocabulary/tests \
      && uv run --quiet python scripts/vocabulary/check_loops.py
  }
  run "loop vocabulary"  loops
  # Flag registry (ADR 0015 §6.5 items 1-4): flags.json and vectors.json valid and consistent,
  # every name-shaped literal in service trees registered, every active entry read by its owners,
  # no reserved entry read, and docs/reference/flags.md regenerated without a diff.
  flags() {
    uv run --quiet ruff check scripts/config \
      && uv run --quiet ruff format --check scripts/config \
      && uv run --quiet mypy --strict scripts/config/check_flags.py scripts/config/gen_flags_doc.py scripts/config/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/config/tests \
      && uv run --quiet python scripts/config/check_flags.py
  }
  run "flags"            flags
  # Local stack (deploy/): broker definitions and permissions match the bus topology.
  deploy_gate() {
    uv run --quiet ruff check scripts/deploy \
      && uv run --quiet ruff format --check scripts/deploy \
      && uv run --quiet mypy --strict scripts/deploy/render_rabbitmq.py scripts/deploy/tests \
      && uv run --quiet pytest -q -p no:cacheprovider scripts/deploy/tests \
      && python3 -I scripts/deploy/render_rabbitmq.py --check
  }
  run "deploy topology"  deploy_gate
  run "data-model vectors"  python3 -I scripts/data_model/check_vectors.py
  run "data-model mappings" uv run --quiet --isolated --no-project --with "pyyaml==6.0.3" \
    -- python -I scripts/data_model/check_mappings.py
fi

if ((${#failed[@]})); then
  echo; echo "FAILED: ${failed[*]}"; exit 1
fi
echo; echo "All gates passed."
