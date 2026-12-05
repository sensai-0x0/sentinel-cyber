"""What a model reads about an incident: a bounded, normalised, decoded view of the bundle.

* Events cited by findings come first; the rest fill up to ``max_events`` (the
  ``max_events_in_context`` setting). ``context.events_total`` says how many exist.
* ``raw_data`` is dropped from events: it repeats the mapped fields and ``unmapped`` keeps every
  source field the mapping did not take, so nothing is lost to the analysis.
* Earlier analysis notes are left out, so one analyst's output never becomes another's input.
* Every string is normalised (:func:`~sentinel_analysis.decode.normalise_tree`), and readable base64
  decodings are attached under ``decoded_hints``; strings that normalisation changed are listed
  under ``obfuscated_paths`` (hidden characters are themselves a signal).

The result is data for :func:`~sentinel_analysis.prompt.data_block`, never for instructions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sentinel_analysis.decode import decoded_hints, normalise_tree, obfuscated_paths
from sentinel_udm import dump

if TYPE_CHECKING:
    from sentinel_udm import IncidentBundle

_DROPPED_EVENT_FIELDS = ("raw_data",)


def _ordered_events(bundle: IncidentBundle, data: dict[str, Any]) -> list[dict[str, Any]]:
    cited = {ref.uid for f in bundle.findings for ref in f.finding_info.related_events}
    events: list[dict[str, Any]] = data["events"]
    first = [e for e in events if e["metadata"]["uid"] in cited]
    rest = [e for e in events if e["metadata"]["uid"] not in cited]
    return first + rest


def build_context(bundle: IncidentBundle, *, max_events: int) -> dict[str, Any]:
    data: dict[str, Any] = dump(bundle)
    events = [
        {k: v for k, v in event.items() if k not in _DROPPED_EVENT_FIELDS}
        for event in _ordered_events(bundle, data)[:max_events]
    ]
    view = {
        "incident_id": data["id"],
        "title": data["title"],
        "tlp": data["tlp"],
        "triage_reasons": data["triage_reasons"],
        "incident": data["incident"],
        "chain": data["chain"],
        "findings": data["findings"],
        "events": events,
        "entities": data["entities"],
        "indicators": data["indicators"],
        "context": {"events_total": len(data["events"]), "events_shown": len(events)},
    }
    normalised = normalise_tree(view)
    normalised["decoded_hints"] = decoded_hints(view)
    normalised["obfuscated_paths"] = obfuscated_paths(view)
    return dict(normalised)
