"""No value ever leaves the library in a finding, a line, a repr or the summary (ADR 0015 §1, §4).

Each case plants a marker in a value, evaluates, and searches every rendered output for it.
"""

from __future__ import annotations

import json

import pytest
from pydantic import SecretStr

from sentinel_config import (
    ENV_FLAG,
    Evaluation,
    FileKind,
    MemoryFile,
    MemoryOpener,
    Owner,
    Snapshot,
    evaluate,
)

MARKER = "zq7mark"
TOKEN_PATH = "/run/secrets/opencti_token"  # noqa: S105 - a fixture path
PASSWORD_PATH = "/run/secrets/rabbitmq_password"  # noqa: S105 - a fixture path


def _secret_file(data: bytes) -> MemoryFile:
    return MemoryFile(kind=FileKind.REGULAR, mode=0o440, owner=Owner.ROOT, data=data)


def _cti(env: str, *extra: tuple[str, str]) -> Snapshot:
    base = (
        (ENV_FLAG, env),
        ("OPENCTI_URL", "https://opencti.example"),
        ("RABBITMQ_USERNAME", "sentinel-cti"),
        ("RABBITMQ_PASSWORD_FILE", PASSWORD_PATH),
    )
    names = {name for name, _ in extra}
    return Snapshot(
        tuple(p for p in base if p[0] not in names) + extra,
        raw_block=True,
    )


def _opener(token: bytes = b"opaque-token\n") -> MemoryOpener:
    return MemoryOpener(
        {TOKEN_PATH: _secret_file(token), PASSWORD_PATH: _secret_file(b"opaque-password\n")}
    )


def _rendered(result: Evaluation) -> str:
    return "\n".join(
        [
            *result.lines(),
            repr(result),
            repr(result.findings),
            *(str(f) for f in result.findings),
            json.dumps(result.summary(), ensure_ascii=False),
            repr(result.values),
            str(result.values),
        ]
    )


CASES: dict[str, Snapshot] = {
    "plain-secret-in-prod": _cti("prod", ("OPENCTI_TOKEN", MARKER)),
    "secret-both-sources": _cti(
        "test", ("OPENCTI_TOKEN", MARKER), ("OPENCTI_TOKEN_FILE", TOKEN_PATH)
    ),
    "url-userinfo": _cti(
        "test",
        ("OPENCTI_URL", f"https://user:{MARKER}@opencti.example"),
        ("OPENCTI_TOKEN", "x"),
    ),
    "url-query": _cti(
        "dev", ("OPENCTI_URL", f"https://opencti.example/?k={MARKER}"), ("OPENCTI_TOKEN", "x")
    ),
    "url-fragment": _cti(
        "dev", ("OPENCTI_URL", f"https://opencti.example/#{MARKER}"), ("OPENCTI_TOKEN", "x")
    ),
    "int-not-parseable": _cti("dev", ("RABBITMQ_PORT", MARKER), ("OPENCTI_TOKEN", "x")),
    "log-trace-in-prod": _cti(
        "prod", ("SENTINEL_LOG", f"{MARKER}=trace"), ("OPENCTI_TOKEN_FILE", TOKEN_PATH)
    ),
    "log-outside-grammar": _cti("dev", ("SENTINEL_LOG", MARKER.upper()), ("OPENCTI_TOKEN", "x")),
    "control-character": _cti("dev", ("OPENCTI_TOKEN", f"{MARKER}\x07")),
    "invalid-env": _cti(MARKER, ("OPENCTI_TOKEN_FILE", TOKEN_PATH)),
    "unknown-prefixed": _cti(
        "test", ("OPENCTI_TOKEN", "x"), ("opencti_url", f"https://{MARKER}.example")
    ),
    "ambient": _cti("prod", ("OPENCTI_TOKEN_FILE", TOKEN_PATH), ("HTTPS_PROXY", MARKER)),
    "foreign-registered-flag": _cti(
        "prod", ("OPENCTI_TOKEN_FILE", TOKEN_PATH), ("SENTINEL_EMITTER_EXCHANGE", MARKER)
    ),
}


@pytest.mark.parametrize("snapshot", CASES.values(), ids=list(CASES))
def test_no_input_value_in_any_output(snapshot: Snapshot) -> None:
    result = evaluate("sentinel-cti", snapshot, _opener())
    assert result.findings or result.exit_code == 0
    assert MARKER not in _rendered(result)
    assert MARKER.upper() not in _rendered(result)


def test_secret_file_content_never_leaves_its_secret_str() -> None:
    snapshot = _cti("prod", ("OPENCTI_TOKEN_FILE", TOKEN_PATH))
    result = evaluate("sentinel-cti", snapshot, _opener(f"{MARKER}\n".encode()))
    assert result.exit_code == 0
    assert MARKER not in _rendered(result)
    token = result.values["OPENCTI_TOKEN"]
    assert isinstance(token, SecretStr)
    assert token.get_secret_value() == MARKER


def test_plain_secret_value_is_a_secret_str() -> None:
    result = evaluate("sentinel-cti", _cti("dev", ("OPENCTI_TOKEN", MARKER)), _opener())
    assert result.exit_code == 0
    token = result.values["OPENCTI_TOKEN"]
    assert isinstance(token, SecretStr)
    assert MARKER not in _rendered(result)


def test_snapshot_repr_and_str_hold_no_value() -> None:
    snapshot = Snapshot((("OPENCTI_TOKEN", MARKER), (ENV_FLAG, "dev")), raw_block=True)
    assert MARKER not in repr(snapshot)
    assert MARKER not in str(snapshot)


def test_a_name_with_control_characters_is_escaped_in_lines() -> None:
    snapshot = _cti("dev", ("OPENCTI_TOKEN", "x"), ("SENTINEL_\nFORGED", "1"))
    result = evaluate("sentinel-cti", snapshot, _opener())
    assert result.findings
    assert all("\n" not in line for line in result.lines())


@pytest.mark.parametrize(
    "url",
    [
        "https://user:placeholder@opencti.example",
        "https://user@opencti.example",
        "https://opencti.example/?debug=1",
        "https://opencti.example/path?",
        "https://opencti.example/#frag",
    ],
)
def test_non_secret_url_with_userinfo_query_or_fragment_is_refused(url: str) -> None:
    snapshot = _cti("dev", ("OPENCTI_URL", url), ("OPENCTI_TOKEN", "x"))
    result = evaluate("sentinel-cti", snapshot, _opener())
    assert [f.as_tuple() for f in result.findings] == [("error", "url_unsafe", "OPENCTI_URL", None)]
    assert result.exit_code == 78
    assert result.summary()["flags"]["OPENCTI_URL"] is None


def test_secret_url_may_carry_credentials() -> None:
    snapshot = Snapshot(
        (
            (ENV_FLAG, "test"),
            ("SENTINEL_EMITTER_AMQP_URL", "amqps://sim:placeholder@rabbitmq.example:5671/x"),
        ),
        raw_block=True,
    )
    result = evaluate("simulator", snapshot, MemoryOpener({}))
    assert result.findings == ()
    assert "placeholder" not in _rendered(result)


def test_line_format() -> None:
    snapshot = _cti(
        "test",
        ("OPENCTI_TOKEN", "x"),
        ("OPENCTI_ALLOW_SYNTHETIC", "true"),
    )
    result = evaluate("sentinel-cti", snapshot, _opener())
    (line,) = result.lines()
    prefix = (
        "config error [requires_unmet] OPENCTI_ALLOW_SYNTHETIC -> "
        f"{'_'.join(('SENTINEL', 'TEST', 'OPENCTI', 'HOSTS'))}: "
    )
    assert line.startswith(prefix)
    assert line.endswith(f"({ENV_FLAG}=test)")
