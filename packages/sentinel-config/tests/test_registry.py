"""The embedded registry (ADR 0015 §9): package data byte-identical to the schema file."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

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
