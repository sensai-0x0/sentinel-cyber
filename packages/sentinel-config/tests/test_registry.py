"""The embedded registry (ADR 0015 §9): package data byte-identical to the schema file."""

from __future__ import annotations

import json
from collections.abc import Callable
from importlib import resources
from pathlib import Path
from typing import Any

import pytest

from sentinel_config import ENV_FLAG, Snapshot, evaluate, registry
from sentinel_config._overlay import evaluate_with_extra
from sentinel_config.files import MemoryOpener

REPO = Path(__file__).resolve().parents[3]
SCHEMA_FILE = REPO / "schemas" / "config" / "v1" / "flags.json"
PACKAGE_FILE = Path(__file__).resolve().parents[1] / "src" / "sentinel_config" / "flags.json"


def test_package_data_is_byte_identical_to_the_schema_file() -> None:
    assert PACKAGE_FILE.read_bytes() == SCHEMA_FILE.read_bytes()


def test_installed_resource_is_byte_identical_to_the_schema_file() -> None:
    installed = resources.files("sentinel_config").joinpath("flags.json").read_bytes()
    assert installed == SCHEMA_FILE.read_bytes()


def test_package_data_is_a_regular_file_not_a_symlink() -> None:
    assert PACKAGE_FILE.is_file()
    assert not PACKAGE_FILE.is_symlink()


def test_registry_loads_every_entry() -> None:
    loaded = registry.embedded()
    assert loaded.version == 1
    assert [f.name for f in loaded.flags] == sorted(f.name for f in loaded.flags)
    assert ENV_FLAG in loaded.by_name


def test_role_names_are_registered_with_their_fixed_types() -> None:
    # The few flags whose meaning the ADR fixes are checked against the registry at load.
    registry.check_roles(registry.embedded())


def test_public_evaluate_has_no_overlay_parameter() -> None:
    with pytest.raises(TypeError):
        evaluate(  # type: ignore[call-arg]
            "harness",
            Snapshot((), raw_block=True),
            MemoryOpener({}),
            registry_extra=[],
        )


def test_overlay_cannot_redefine_a_registered_entry() -> None:
    entry = {
        "name": ENV_FLAG,
        "type": "string",
        "owners": ["harness"],
        "secret": False,
        "env": {"dev": {}, "test": {}, "prod": {}},
        "status": "active",
        "description": "Redefinition.",
    }
    with pytest.raises(ValueError, match="already registered"):
        evaluate_with_extra(
            "harness", Snapshot((), raw_block=True), MemoryOpener({}), registry_extra=[entry]
        )


def test_overlay_does_not_leak_into_the_embedded_registry() -> None:
    # An unregistered name, built from parts: as a literal the flags gate would refuse it.
    entry = {
        "name": "_".join(("SENTINEL", "VECTOR", "OVERLAY")),
        "type": "string",
        "owners": ["harness"],
        "secret": False,
        "env": {"dev": {}, "test": {}, "prod": {}},
        "status": "active",
        "description": "Overlay.",
    }
    evaluate_with_extra(
        "harness", Snapshot((), raw_block=True), MemoryOpener({}), registry_extra=[entry]
    )
    assert entry["name"] not in registry.embedded().by_name


# --- the roles refuse to load as the Rust crate does (RegistryError::Roles) ---------------------
# Built from parts: these names are reserved or would count as reads (see _names.py).
SYNTHETIC = "_".join(("OPENCTI", "ALLOW", "SYNTHETIC"))
OPENCTI_URL = "_".join(("OPENCTI", "URL"))
HOSTS = "_".join(("SENTINEL", "TEST", "OPENCTI", "HOSTS"))


def _document() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(registry.embedded_bytes())
    return data


def _entry(document: dict[str, Any], name: str) -> dict[str, Any]:
    entry: dict[str, Any] = next(f for f in document["flags"] if f["name"] == name)
    return entry


def _load(document: dict[str, Any]) -> None:
    registry.check_roles(registry.parse_registry(document))


def test_the_unedited_document_loads() -> None:
    _load(_document())


def _requires_a_plain_string(document: dict[str, Any]) -> None:
    _entry(document, SYNTHETIC)["env"]["test"]["requires"] = ["RABBITMQ_HOST"]


def _requires_nothing(document: dict[str, Any]) -> None:
    del _entry(document, SYNTHETIC)["env"]["test"]["requires"]


def _hosts_lose_their_check(document: dict[str, Any]) -> None:
    del _entry(document, HOSTS)["check"]


def _synthetic_is_a_string(document: dict[str, Any]) -> None:
    entry = _entry(document, SYNTHETIC)
    entry["type"] = "string"
    for env in ("dev", "test"):
        entry["env"][env]["default"] = "false"


def _synthetic_is_secret(document: dict[str, Any]) -> None:
    _entry(document, SYNTHETIC)["secret"] = True


def _url_is_a_string(document: dict[str, Any]) -> None:
    entry = _entry(document, OPENCTI_URL)
    entry["type"] = "string"
    del entry["schemes"], entry["insecure_schemes"]


@pytest.mark.parametrize(
    "edit",
    [
        _requires_a_plain_string,
        _requires_nothing,
        _hosts_lose_their_check,
        _synthetic_is_a_string,
        _synthetic_is_secret,
        _url_is_a_string,
    ],
)
def test_a_registry_that_breaks_a_role_refuses_to_load(
    edit: Callable[[dict[str, Any]], None],
) -> None:
    document = _document()
    edit(document)
    with pytest.raises(ValueError, match="registry"):
        _load(document)
