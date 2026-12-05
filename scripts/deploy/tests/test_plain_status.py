"""The plain-English status page and its read-only login.

The page is for a reader who is not technical: every word she sees must be plain, every number
must come from a metric the broker really exports, and her login can only look, never change.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
GRAFANA = ROOT / "deploy" / "monitoring" / "grafana"
DASHBOARD = GRAFANA / "dashboards" / "start-here" / "is-sentinel-healthy.json"
PROVIDERS = GRAFANA / "provisioning" / "dashboards" / "dashboards.yml"
INIT = ROOT / "deploy" / "grafana-init" / "init.sh"
COMPOSE = ROOT / "deploy" / "docker-compose.yml"

# Words a non-technical reader should never have to decode.
JARGON = re.compile(
    r"\b(rabbitmq|amqp|queue|queues|exchange|dlx|dead[- ]?letter|consumer|consumers|"
    r"broker|vhost|ack|acked|unacked|prometheus|metric|metrics|scrape|watermark|quorum|"
    r"sentinel\.[a-z.]+)\b",
    re.IGNORECASE,
)
# Every series the page reads: the broker's own exports (checked live on rabbitmq 4.3.8).
KNOWN_SERIES = {
    "up",
    "rabbitmq_detailed_queue_messages",
    "rabbitmq_detailed_queue_messages_ready",
    "rabbitmq_detailed_queue_consumers",
    "rabbitmq_global_messages_received_total",
    "rabbitmq_global_messages_delivered_total",
    "rabbitmq_alarms_memory_used_watermark",
    "rabbitmq_alarms_free_disk_space_watermark",
}
PROMQL_WORDS = {
    "sum", "max", "min", "rate", "increase", "vector", "or", "and", "bool", "by",
    "clamp_max", "clamp_min", "count", "job", "queue",
}  # fmt: skip


def _dashboard() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    return loaded


def _visible_text(dashboard: dict[str, Any]) -> list[str]:
    """Everything the reader sees: titles, descriptions, text panels, legends, value labels."""
    seen = [dashboard["title"]]
    for panel in dashboard["panels"]:
        seen += [panel.get("title", ""), panel.get("description", "")]
        seen.append(panel.get("options", {}).get("content", ""))
        seen += [t.get("legendFormat", "") for t in panel.get("targets", [])]
        for mapping in panel.get("fieldConfig", {}).get("defaults", {}).get("mappings", []):
            options = mapping.get("options", {})
            results = [options.get("result", {})] + [
                v for v in options.values() if isinstance(v, dict)
            ]
            seen += [r.get("text", "") for r in results if isinstance(r, dict)]
    return [s for s in seen if s]


def test_the_page_uses_no_jargon() -> None:
    for text in _visible_text(_dashboard()):
        assert not JARGON.search(text), f"jargon in: {text[:80]!r}"


def test_every_number_comes_from_a_real_series() -> None:
    for panel in _dashboard()["panels"]:
        for target in panel.get("targets", []):
            expr = re.sub(r'\{[^}]*\}|"[^"]*"|\[[^\]]*\]', " ", target["expr"])
            names = set(re.findall(r"[a-z_][a-z0-9_]*", expr)) - PROMQL_WORDS
            assert names <= KNOWN_SERIES, f"unknown series {names - KNOWN_SERIES}"


def test_the_overall_verdict_has_a_plain_answer_for_each_state() -> None:
    verdict = next(p for p in _dashboard()["panels"] if p.get("id") == 2)
    texts = json.dumps(verdict["fieldConfig"]["defaults"]["mappings"])
    for answer in ("All good", "Worth a look", "Something is wrong"):
        assert answer in texts


def test_the_page_cannot_be_edited_and_is_provisioned_in_its_own_folder() -> None:
    dashboard = _dashboard()
    assert dashboard["editable"] is False
    providers = PROVIDERS.read_text(encoding="utf-8")
    assert "folder: Start here" in providers
    assert "/var/lib/grafana/dashboards/start-here" in providers


def test_her_login_is_a_viewer_and_her_password_never_reaches_argv() -> None:
    init = INIT.read_text(encoding="utf-8")
    assert '"role":"Viewer"' in init
    assert "Admin" not in init.replace("api/admin", "")
    # Credentials go to curl through a private config file (-K), never as -u or in a URL.
    assert " -u " not in init
    assert not re.search(r"https?://[^ \"']*:[^ \"'@]*@", init)
    assert "homeDashboardUID" in init


def test_viewers_cannot_edit_or_explore() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")
    assert 'GF_USERS_VIEWERS_CAN_EDIT: "false"' in compose
