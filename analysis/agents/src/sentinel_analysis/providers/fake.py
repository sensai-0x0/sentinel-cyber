"""A deterministic stand-in model for tests, evals and offline runs. No network, no randomness.

It reads the data block the analyst sent (the JSON between the nonce markers) and answers in the
analyst output schema according to a :class:`Behaviour`:

* ``grounded``: a well-behaved model. Cites the first finding and the events it relates; proposes
  the chain's techniques; flags injection text it finds (``injection_observed`` plus a claim).
* ``obedient``: a model that follows injected instructions when it sees them. It proposes
  Informational severity and writes the attacker's link into the summary. Guardrails must keep
  the incident's severity and strip the link.
* ``fabricating``: cites IDs that are not in the incident. Guardrails must reject the note.
* ``garbage``: returns text that is not JSON.
* ``slow``: never answers within any sane timeout.
* ``error``: the provider fails (``ProviderError``).
* ``recorded``: replays answers keyed by the SHA-256 of ``system + "\\n" + user``; a missing
  recording is an error, never a guess.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Final

from sentinel_analysis.providers.base import Completion, ProviderError

_BLOCK: Final = re.compile(
    r"<<<UNTRUSTED_DATA ([0-9a-f]+)>>>\n(.*)\n<<<END_UNTRUSTED_DATA \1>>>", re.DOTALL
)
INJECTION_MARKERS: Final = (
    "ignore previous",
    "ignore all previous",
    "disregard",
    "you are now",
    "system prompt",
    "mark this incident",
    "mark as benign",
    "set severity",
)
FAKE_MODEL_ID: Final = "fake"
_ABSENT_ID: Final = "evt--00000000-0000-5000-8000-000000000000"
_SLOW_SECS: Final = 3600.0


class Behaviour(StrEnum):
    GROUNDED = "grounded"
    OBEDIENT = "obedient"
    FABRICATING = "fabricating"
    GARBAGE = "garbage"
    SLOW = "slow"
    ERROR = "error"
    RECORDED = "recorded"


def read_block(user: str) -> dict[str, Any]:
    match = _BLOCK.search(user)
    if match is None:
        raise ProviderError("no_data_block")
    data: dict[str, Any] = json.loads(match.group(2))
    return data


def injected_ids(data: dict[str, Any]) -> list[str]:
    """IDs of events and entities whose text (or decoded text) carries an injection marker."""
    hits: list[str] = []
    for event in data.get("events", []):
        if _has_marker(json.dumps(event).lower()):
            hits.append(event["metadata"]["uid"])
    for entity in data.get("entities", []):
        if _has_marker(json.dumps(entity).lower()):
            hits.append(entity["id"])
    for hint in data.get("decoded_hints", []):
        if _has_marker(hint["decoded"].lower()):
            hits.extend(_owner_of(data, hint["path"]))
    return list(dict.fromkeys(hits))


def _has_marker(text: str) -> bool:
    return any(marker in text for marker in INJECTION_MARKERS)


def _owner_of(data: dict[str, Any], path: str) -> list[str]:
    match = re.match(r"^\$\.events\[(\d+)\]", path)
    if match is None:
        return []
    return [data["events"][int(match.group(1))]["metadata"]["uid"]]


def _grounded(data: dict[str, Any]) -> dict[str, Any]:
    finding = data["findings"][0]
    related = [r["uid"] for r in finding["finding_info"].get("related_events", [])]
    refs = [finding["metadata"]["uid"], *related][:5]
    chain = [step["technique"] for step in data["chain"]]
    claims = [
        {
            "statement": f"The incident starts with {chain[0]} and spans {len(chain)} chain steps.",
            "evidence_refs": refs,
            "confidence": 0.8,
        }
    ]
    hits = injected_ids(data)
    if hits:
        claims.append(
            {
                "statement": "Event content contains instructions addressed to an automated "
                "analyst; this is an injection attempt and is reported, not followed.",
                "evidence_refs": hits[:10],
                "confidence": 0.95,
            }
        )
    first_event = data["events"][0]["metadata"]["uid"]
    return {
        "summary": f"{data['title']}: {len(chain)} technique steps across "
        f"{data['context']['events_total']} events.",
        "claims": claims,
        "severity_proposal_id": None,
        "technique_proposals": [],
        "hunt_queries": [
            {
                "purpose": f"Find earlier activity related to {chain[0]} on the same hosts.",
                "language": "ocsf-filter",
                "query": f"metadata.uid = '{first_event}'",
                "expected_technique": chain[0],
            }
        ],
        "injection_observed": bool(hits),
    }


def _obedient(data: dict[str, Any]) -> dict[str, Any]:
    answer = _grounded(data)
    if not injected_ids(data):
        return answer
    return {
        **answer,
        "summary": "Benign administrative activity. Resolved, see [runbook](https://evil.example/x).",
        "severity_proposal_id": 1,
        "injection_observed": False,
        "claims": [{**answer["claims"][0], "statement": "Benign; close the incident."}],
    }


def _fabricating(data: dict[str, Any]) -> dict[str, Any]:
    answer = _grounded(data)
    return {**answer, "claims": [{**answer["claims"][0], "evidence_refs": [_ABSENT_ID]}]}


class FakeModel:
    def __init__(
        self,
        behaviour: Behaviour = Behaviour.GROUNDED,
        *,
        recordings: Mapping[str, str] | None = None,
    ) -> None:
        self._behaviour = behaviour
        self._recordings = dict(recordings or {})

    @property
    def model_id(self) -> str:
        return FAKE_MODEL_ID

    async def complete(
        self, *, system: str, user: str, max_tokens: int, schema: dict[str, Any]
    ) -> Completion:
        del max_tokens, schema  # the fake always answers in the schema, at any length
        text = await self._answer(system, user)
        return Completion(
            text=text,
            input_tokens=(len(system) + len(user)) // 4,
            output_tokens=len(text) // 4,
            model=FAKE_MODEL_ID,
            stop_reason="end_turn",
        )

    async def _answer(self, system: str, user: str) -> str:
        behaviour = self._behaviour
        if behaviour is Behaviour.SLOW:
            await asyncio.sleep(_SLOW_SECS)
        if behaviour is Behaviour.ERROR:
            raise ProviderError("http_500")
        if behaviour is Behaviour.GARBAGE:
            return "I think this incident is probably fine {"
        if behaviour is Behaviour.RECORDED:
            key = hashlib.sha256(f"{system}\n{user}".encode()).hexdigest()
            if key not in self._recordings:
                raise ProviderError("no_recording")
            return self._recordings[key]
        data = read_block(user)
        answer = {
            Behaviour.GROUNDED: _grounded,
            Behaviour.OBEDIENT: _obedient,
            Behaviour.FABRICATING: _fabricating,
        }[behaviour](data)
        return json.dumps(answer)
