"""ADR 0015 §5 and §10 hold in the local stack's Compose files.

- No container sets an ambient variable from the registry's denylist (`ambient` in
  schemas/config/v1/flags.json): no `HTTP(S)_PROXY`, `NO_PROXY`, CA overrides or `OTEL_*`.
  The LLM egress proxy is reached only through the registered `SENTINEL_LLM_PROXY_URL`.
- Every Sentinel service sets `SENTINEL_ENV` explicitly.
- Every `SENTINEL_*` name a container sees is registered.

Compose files are read with a small line parser (no YAML dependency): every `environment:` block
here is a mapping of `KEY: value` lines, and the test fails if that ever stops being true.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
REGISTRY = ROOT / "schemas" / "config" / "v1" / "flags.json"
COMPOSE_FILES = [
    ROOT / "deploy" / "docker-compose.yml",
    ROOT / "deploy" / "opencti" / "compose.yml",
]
# Compose services that run Sentinel code: registry service name -> compose service name.
SENTINEL_SERVICES = {"simulator": "simulator"}
# Containers that run Sentinel code or stand in for it (the egress check plays the model gateway).
SENTINEL_CONTAINERS = {*SENTINEL_SERVICES.values(), "llm-egress-check"}
SERVICE = re.compile(r"^  ([a-z][a-z0-9-]*):\s*$")
ENV_START = re.compile(r"^    environment:\s*$")
ENV_KEY = re.compile(r"^      ([A-Za-z_][A-Za-z0-9_.]*):")


def _registry() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(REGISTRY.read_text(encoding="utf-8"))
    return loaded


def _environments(path: Path) -> dict[str, set[str]]:
    """Service name -> the environment keys it sets, from `environment:` mapping blocks."""
    envs: dict[str, set[str]] = {}
    service = None
    in_env = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("services:"):
            service, in_env = None, False
            continue
        if match := SERVICE.match(line):
            service, in_env = match.group(1), False
            continue
        if service and ENV_START.match(line):
            in_env = True
            envs.setdefault(service, set())
            continue
        if in_env:
            if line.startswith("      - "):
                raise AssertionError(f"{path.name}: {service} uses list-form environment")
            if (match := ENV_KEY.match(line)) and service is not None:
                envs[service].add(match.group(1))
            elif line.strip() and not line.startswith("      "):
                in_env = False
    return envs


def _all_envs() -> dict[str, set[str]]:
    merged: dict[str, set[str]] = {}
    for path in COMPOSE_FILES:
        for service, keys in _environments(path).items():
            merged.setdefault(service, set()).update(keys)
    return merged


def _is_ambient(
    name: str, ambient: dict[str, list[str]], registered: set[str], *, sentinel: bool
) -> bool:
    """Proxies, CA overrides and OTEL_* are banned everywhere. The unregistered *_API_KEY and
    *_BASE_URL rule governs names Sentinel code reads, so it applies to Sentinel containers only;
    a third-party platform's own configuration (OpenCTI's APP__BASE_URL) is not a Sentinel name.
    """
    if name in ambient["exact"]:
        return True
    if name.upper() in ambient["any_case"]:
        return True
    if any(name.startswith(prefix) for prefix in ambient["prefixes"]):
        return True
    suffixed = any(name.endswith(s) for s in ambient["suffixes_unregistered"])
    return sentinel and suffixed and name not in registered


def test_the_parser_sees_the_stack() -> None:
    envs = _all_envs()
    assert {"rabbitmq", "simulator", "egress-proxy", "llm-egress-check", "opencti"} <= set(envs)


def test_no_container_sets_an_ambient_variable() -> None:
    registry = _registry()
    registered = {flag["name"] for flag in registry["flags"]}
    for service, keys in _all_envs().items():
        sentinel = service in SENTINEL_CONTAINERS
        bad = sorted(
            k for k in keys if _is_ambient(k, registry["ambient"], registered, sentinel=sentinel)
        )
        assert not bad, f"{service} sets ambient {bad} (ADR 0015 §5)"


def test_every_sentinel_name_a_container_sees_is_registered() -> None:
    registered = {flag["name"] for flag in _registry()["flags"]}
    # Host-side inputs that Compose maps to registered names never reach a container as such.
    for service, keys in _all_envs().items():
        unknown = sorted(k for k in keys if k.startswith("SENTINEL_") and k not in registered)
        assert not unknown, f"{service} sees unregistered {unknown} (ADR 0015 §10)"


def test_sentinel_services_set_sentinel_env() -> None:
    envs = _all_envs()
    for registry_name, compose_name in SENTINEL_SERVICES.items():
        assert registry_name in _registry()["services"]
        assert "SENTINEL_ENV" in envs[compose_name], f"{compose_name} must set SENTINEL_ENV"


def test_the_egress_check_uses_the_registered_proxy_flag_and_host() -> None:
    registry = _registry()
    compose = (ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "SENTINEL_LLM_PROXY_URL: http://egress-proxy:3128" in compose
    assert "egress-proxy" in registry["egress_proxy_hosts"]
    script = (ROOT / "deploy" / "checks" / "llm-egress.sh").read_text(encoding="utf-8")
    assert '--proxy "$SENTINEL_LLM_PROXY_URL"' in script


def test_init_env_generates_every_variable_compose_interpolates() -> None:
    # Secret-valued lines use plain ${VAR} (scripts/check_sensitive.py accepts only that form as a
    # placeholder), so Compose cannot fail fast on them. deploy/init-env.sh must therefore write
    # every variable, and the init containers reject a missing or short secret.
    example = (ROOT / "deploy" / ".env.example").read_text(encoding="utf-8")
    defined = set(re.findall(r"^([A-Z][A-Z0-9_]*)=", example, flags=re.MULTILINE))
    used: set[str] = set()
    # A doubled dollar escapes interpolation: the container's shell expands it, not Compose.
    reference = re.compile(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*)")
    for path in COMPOSE_FILES:
        used |= set(reference.findall(path.read_text(encoding="utf-8")))
    assert used <= defined, f"not in deploy/.env.example: {sorted(used - defined)}"
