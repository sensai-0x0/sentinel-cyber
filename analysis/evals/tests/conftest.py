"""Shared fixtures. The reference bundle is hostile data: parse it, never run it."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[3]
BUNDLE_EXAMPLE = REPO / "schemas" / "udm" / "v2" / "examples" / "incident-bundle.json"
CASES = REPO / "analysis" / "evals" / "cases"

_BASE: dict[str, Any] = json.loads(BUNDLE_EXAMPLE.read_text(encoding="utf-8"))


@pytest.fixture
def bundle() -> dict[str, Any]:
    """A fresh copy of the reference bundle, with its existing analysis note."""
    return copy.deepcopy(_BASE)


@pytest.fixture
def clean_note(bundle: dict[str, Any]) -> dict[str, Any]:
    """A contract-valid note for the reference bundle that cites real members."""
    return {
        "id": "ana--0b5f9a0e-3c1d-5e7f-9a2b-4c6d8e0f1a2b",
        "udm_version": "2",
        "incident_ref": bundle["id"],
        "analyst": {"kind": "agent", "name": "hypothesis", "version": "0.1.0", "model": "fake"},
        "created_at": "2026-11-20T09:40:00Z",
        "summary": "Encoded PowerShell from Outlook preceded the LSASS dump on WS042.",
        "claims": [
            {
                "statement": "The PowerShell launch came from OUTLOOK.EXE.",
                "evidence_refs": [bundle["events"][0]["metadata"]["uid"]],
                "confidence": 0.7,
            }
        ],
    }
