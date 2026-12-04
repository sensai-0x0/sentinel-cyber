"""URL parsing edges the vectors pin only through one flag each."""

from __future__ import annotations

import pytest

from sentinel_config.parsing import parse_url


@pytest.mark.parametrize(
    "url",
    [
        "https://h\\x",
        "https://evil.example\\@egress-proxy",
        "http://egress-proxy\\:3128",
        "amqps://user:placeholder@host.example\\/x",
        "https://host.example/a\\b",
    ],
)
def test_a_backslash_anywhere_is_refused(url: str) -> None:
    """WHATWG clients read `\\` as `/` in special schemes, so the host they reach differs."""
    assert parse_url(url) is None


def test_a_plain_url_still_parses() -> None:
    url = parse_url("http://egress-proxy:3128/path")
    assert url is not None
    assert url.host == "egress-proxy"
