"""`python -m sentinel_config check --service <s>` (ADR 0015 §8): findings, summary, 0 or 78."""

from __future__ import annotations

import json
import subprocess
import sys

from sentinel_config import ENV_FLAG

MARKER = "zq7mark"


def _check(service: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - our own interpreter and module, fixed arguments
        [sys.executable, "-I", "-m", "sentinel_config", "check", "--service", service],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_clean_dev_exits_0_and_prints_the_summary() -> None:
    done = _check("harness", {ENV_FLAG: "dev"})
    assert done.returncode == 0, done.stderr
    summary = json.loads(done.stdout)
    assert summary["service"] == "harness"
    assert summary["environment"] == "dev"
    assert summary["snapshot"]["raw_block"] is sys.platform.startswith("linux")
    assert "config_hash" in done.stderr


def test_refused_profile_exits_78_with_finding_lines() -> None:
    done = _check("harness", {ENV_FLAG: "prod"})
    assert done.returncode == 78
    assert (
        f"config error [forbidden_in_env] {ENV_FLAG}: " in done.stderr
        and f"({ENV_FLAG}=prod)" in done.stderr
    )
    assert json.loads(done.stdout)["environment"] == "prod"


def test_no_value_is_printed() -> None:
    done = _check(
        "sentinel-cti",
        {
            ENV_FLAG: "prod",
            "OPENCTI_TOKEN": MARKER,
            "OPENCTI_URL": f"https://u:{MARKER}@opencti.example",
        },
    )
    assert done.returncode == 78
    assert MARKER not in done.stdout
    assert MARKER not in done.stderr


def test_unknown_service_is_a_usage_error() -> None:
    done = _check("no-such-service", {ENV_FLAG: "dev"})
    assert done.returncode == 2
