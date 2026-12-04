"""Analysts have no tools (ADR 0007 row 8, `.agents/rules/ai-security.md`).

Until a config loader exists, this reads `analysis/config/agents.yaml` as text and allows only the
shape below under `analysts:`. Anything else fails, so a new name for a capability fails by default.
The loader, when it is written, must reject unknown keys itself (for example a pydantic model with
`extra="forbid"`); that is the real control, and this test guards until then.

    analysts:
      <name>:
        purpose: <text>
        may_propose: [<items>]
"""

from __future__ import annotations

import re
from pathlib import Path

CONFIG = Path(__file__).resolve().parents[2] / "config" / "agents.yaml"
ANALYST_KEYS = frozenset({"purpose", "may_propose"})
ANALYST = re.compile(r"^  [a-z][a-z0-9-]*:$")
ANALYST_FIELD = re.compile(r"^    ([a-z_]+): \S")
TOOLS_WORD = re.compile(r"\btools\b", re.IGNORECASE)
# Flow mappings, merge keys, anchors, aliases and explicit keys have no use in this file.
YAML_INDIRECTION = re.compile(r"[{&*]|<<|^\s*\?")


def problems(text: str) -> list[str]:
    """Every line that breaks the allowed shape, as `line N: why`."""
    found: list[str] = []
    in_analysts = False
    for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        line = raw.split("#", 1)[0].rstrip()
        if not line:
            continue
        if TOOLS_WORD.search(line):
            found.append(f"line {number}: declares tools")
        if not line.startswith(" "):
            in_analysts = line == "analysts:"
            continue
        if not in_analysts:
            continue
        if YAML_INDIRECTION.search(line):
            found.append(f"line {number}: flow mapping, anchor, alias, merge or explicit key")
        elif ANALYST.match(line):
            continue
        elif (field := ANALYST_FIELD.match(line)) is None or field.group(1) not in ANALYST_KEYS:
            found.append(f"line {number}: only {sorted(ANALYST_KEYS)} are allowed under an analyst")
    return found


def test_analysts_have_only_purpose_and_may_propose() -> None:
    assert problems(CONFIG.read_text(encoding="utf-8")) == []


HEAD = "analysts:\n  attribution:\n    purpose: x\n"


def test_the_check_refuses_every_form_of_a_capability() -> None:
    planted = [
        HEAD + "    tools: [opencti_read]\n",
        HEAD + '    "tools": []\n',
        "analysts:\n  attribution: {purpose: x, tools: [opencti_read]}\n",
        HEAD + "    ? tools\n    : [x]\n",
        HEAD + "    - tools: [x]\n",
        HEAD + "    <<: *with_capabilities\n",
        '{"analysts": {"a": {"tools": []}}}\n',
        HEAD + "    functions: [x]\n",
        HEAD + "    mcp_servers: [x]\n",
        HEAD + "    plugins: [x]\n",
        HEAD + "    may_propose: [x]\n      nested: y\n",
        "guardrails:\n  tools: none\n",
    ]
    for text in planted:
        assert problems(text) != [], text


def test_the_check_accepts_the_allowed_shape() -> None:
    allowed = HEAD + "    may_propose: [techniques]   # tools: only in a comment\r\n  narrator:\n"
    assert problems(allowed + "    may_propose: []\n") == []
