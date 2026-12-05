from __future__ import annotations

from typing import Any

from sentinel_analysis.context import build_context
from sentinel_udm import IncidentBundle
from sentinel_udm.ids import event_id_native


def test_context_drops_raw_data_and_earlier_notes(bundle: IncidentBundle, note: Any) -> None:
    with_note = bundle.model_copy(update={"analysis": (note,)})
    context = build_context(with_note, max_events=500)
    assert "analysis" not in context
    assert all("raw_data" not in e for e in context["events"])
    assert context["context"] == {"events_total": 7, "events_shown": 7}
    assert context["incident_id"] == bundle.id


def test_cited_events_come_first_and_the_cap_holds(bundle_raw: dict[str, Any]) -> None:
    uncited = dict(bundle_raw["events"][0])
    uncited["metadata"] = {**uncited["metadata"], "uid": event_id_native("test", "uncited")}
    bundle_raw["events"] = [uncited, *bundle_raw["events"]]
    bundle = IncidentBundle.model_validate(bundle_raw)
    context = build_context(bundle, max_events=3)
    shown = [e["metadata"]["uid"] for e in context["events"]]
    assert len(shown) == 3
    assert uncited["metadata"]["uid"] not in shown
    assert context["context"] == {"events_total": 8, "events_shown": 3}


def test_encoded_powershell_in_the_reference_is_decoded(bundle: IncidentBundle) -> None:
    hints = build_context(bundle, max_events=500)["decoded_hints"]
    assert any("WebClient" in h["decoded"] for h in hints)
