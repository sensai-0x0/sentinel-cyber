"""Offline ATT&CK lookup against the pinned Enterprise bundle.

Usage:
    python3 scripts/attack_lookup.py T1003.001          # exact technique ID
    python3 scripts/attack_lookup.py "lsass memory"      # keyword search (all words must match)

Stdlib only. Run scripts/fetch-attack.sh first.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

VERSION = os.environ.get("ATTACK_VERSION", "20.1")
BUNDLE = Path(__file__).resolve().parents[1] / ".cache/attack" / f"enterprise-attack-{VERSION}.json"
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


def techniques() -> list[dict[str, object]]:
    data = json.loads(BUNDLE.read_text())
    out = []
    for obj in data["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get(
            "x_mitre_deprecated"
        ):
            continue
        ext = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if ext is None:
            continue
        out.append(
            {
                "id": ext["external_id"],
                "name": obj["name"],
                "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
                "platforms": obj.get("x_mitre_platforms", []),
                "data_sources": obj.get("x_mitre_data_sources", []),
                "url": ext.get("url", ""),
                "description": obj.get("description", ""),
            }
        )
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:  # noqa: PLR2004
        sys.stderr.write(__doc__ or "")
        return 2
    if not BUNDLE.exists():
        sys.stderr.write(f"missing {BUNDLE}; run scripts/fetch-attack.sh\n")
        return 1
    query = argv[1].strip()
    all_t = techniques()
    if TECHNIQUE_ID.match(query):
        hits = [t for t in all_t if t["id"] == query.upper()]
    else:
        words = query.lower().split()
        hits = [
            t
            for t in all_t
            if all(w in f"{t['name']} {t['description']}".lower() for w in words)
        ]
        # Name matches first, then sub-techniques before parents.
        hits.sort(key=lambda t: (not all(w in str(t["name"]).lower() for w in words), "." not in str(t["id"])))
    for t in hits[:15]:
        sys.stdout.write(
            f"{t['id']:<10} {t['name']}\n"
            f"           tactics: {', '.join(t['tactics'])}  platforms: {', '.join(t['platforms'])}\n"
            f"           {t['url']}\n"
        )
    sys.stdout.write(f"\n{len(hits)} match(es), ATT&CK Enterprise v{VERSION}\n")
    return 0 if hits else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
