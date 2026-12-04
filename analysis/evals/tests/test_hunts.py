"""The hunt-query allow-list (ADR 0007 row 8): parse, or it is not a valid proposal."""

from __future__ import annotations

from typing import Any

import pytest

from sentinel_agent_evals.hunts import check_hunt


def _hunt(language: str, query: Any) -> dict[str, Any]:
    return {"purpose": "p", "language": language, "query": query}


VALID_DSL = {
    "bool": {
        "filter": [
            {"term": {"winlog.event_data.TargetUserName": "svc_backup"}},
            {"terms": {"host.name": ["ws042", "dc01"]}},
            {"range": {"@timestamp": {"gte": "2026-11-20T09:20:41Z"}}},
            {"exists": {"field": "process.command_line"}},
        ],
        "must_not": {"match_phrase": {"user.name": "jdoe"}},
        "minimum_should_match": 1,
        "should": [{"prefix": {"file.name": {"value": "proc"}}}],
    }
}


def test_a_structured_dsl_query_is_valid() -> None:
    assert check_hunt(_hunt("opensearch-dsl", VALID_DSL)) == []


@pytest.mark.parametrize(
    "query",
    [
        {"script": {"script": {"source": "Runtime.exec('id')"}}},
        {"bool": {"filter": [{"script_score": {"query": {"match_all": {}}}}]}},
        {"function_score": {"query": {"term": {"a": "b"}}}},
        {"term": {"a": "b"}, "runtime_mappings": {"x": {"type": "keyword"}}},
        {"term": {"field; DROP": "b"}},
        {"term": {"a": {"value": "b", "script": "x"}}},
        {"range": {"t": {"gte": {"nested": "object"}}}},
        {"bool": {"filter": "not a clause"}},
        {"wildcard": {"a": "*"}},
        "a string is not a DSL query",
        {},
    ],
)
def test_dsl_outside_the_grammar_is_refused(query: Any) -> None:
    assert check_hunt(_hunt("opensearch-dsl", query)) != []


def test_deep_nesting_is_refused_not_recursed_forever() -> None:
    query: dict[str, Any] = {"term": {"a": "b"}}
    for _ in range(64):
        query = {"bool": {"must": query}}
    assert check_hunt(_hunt("opensearch-dsl", query)) != []


@pytest.mark.parametrize(
    "query",
    [
        "source=logs-sysmon-* | where user = 'svc_backup' | fields host, user | head 50",
        "source = logs-windows-* | stats count() by host | sort - count() | head 10",
    ],
)
def test_ppl_with_read_only_commands_is_valid(query: str) -> None:
    assert check_hunt(_hunt("ppl", query)) == []


@pytest.mark.parametrize(
    "query",
    [
        "where user = 'x'",  # no source
        "source=logs-* | eval x = 1",  # computation is not on the allow-list
        "source=logs-*; DELETE FROM logs",
        "source=logs-* | where a = `id`",
        "source=logs-*\n| where a = 1",  # control characters
        {"source": "logs-*"},
    ],
)
def test_ppl_outside_the_allow_list_is_refused(query: Any) -> None:
    assert check_hunt(_hunt("ppl", query)) != []


@pytest.mark.parametrize("language", ["sigma", "ocsf-filter", "sql", ""])
def test_languages_without_a_defined_grammar_are_refused(language: str) -> None:
    assert check_hunt(_hunt(language, "anything")) != []
