"""The logging handler: stdlib records become schema-valid, sanitised, content-free lines."""

from __future__ import annotations

import io
import json
import logging
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator

from sentinel_log import SentinelHandler, configure
from sentinel_log._native import MAX_ATTRIBUTES, MAX_INPUT_BYTES
from sentinel_log.handler import raw_json

SCHEMA = Path(__file__).resolve().parents[4] / "schemas" / "log" / "v1" / "log-record.schema.json"
VALIDATOR = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))


class Opaque:
    """An object whose str() is event content; it must never reach a log."""

    def __str__(self) -> str:
        return "powershell -enc CONTENT-MARKER"

    __repr__ = __str__


@pytest.fixture
def logged() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    stream = io.StringIO()
    logger = logging.getLogger("sentinel_cti.admission")
    handler = SentinelHandler("sentinel-cti", "0.1.0", stream=stream)
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    yield logger, stream
    logger.removeHandler(handler)
    logger.propagate = True


def only_sentinel(logger: logging.Logger) -> None:
    """Detach pytest's capture handler (added per test), which raises on bad records itself."""
    for other in [h for h in logger.handlers if not isinstance(h, SentinelHandler)]:
        logger.removeHandler(other)


def lines(stream: io.StringIO) -> list[dict[str, Any]]:
    out = []
    for line in stream.getvalue().splitlines():
        record = json.loads(line)
        errors = [e.message for e in VALIDATOR.iter_errors(record)]
        assert not errors, errors
        out.append(record)
    return out


def test_extra_fields_become_attributes(logged: tuple[logging.Logger, io.StringIO]) -> None:
    logger, stream = logged
    logger.warning(
        "bundle rejected",
        extra={
            "reject_code": "integrity",
            "incident_id": "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c",
            "violation_codes": ["I001"],
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        },
    )
    [record] = lines(stream)
    assert record["severity_text"] == "WARN"
    assert record["severity_number"] == 13
    assert record["body"] == "bundle rejected"
    assert record["scope"] == "sentinel_cti.admission"
    assert record["resource"] == {"service.name": "sentinel-cti", "service.version": "0.1.0"}
    assert record["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert record["attributes"]["reject_code"] == "integrity"
    assert record["attributes"]["violation_codes"] == "[structured]"
    assert record["timestamp"].endswith("Z")


def test_objects_and_exceptions_never_leak_content(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged

    def fail() -> None:
        raise ValueError(str(Opaque()))

    try:
        fail()
    except ValueError:
        logger.exception("normalise failed", extra={"event": Opaque(), "password": "hunter2"})
    [record] = lines(stream)
    text = json.dumps(record)
    assert "CONTENT-MARKER" not in text
    assert "hunter2" not in text
    assert record["attributes"]["exception.type"] == "ValueError"
    assert record["attributes"]["event"] == "<Opaque>"
    assert record["attributes"]["password"] == "[redacted]"  # noqa: S105 (the redaction marker)
    assert record["severity_text"] == "ERROR"


def test_injection_in_the_message_cannot_forge_a_line(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    logger.info('ok\n{"severity_text":"INFO","body":"forged"}\x1b[2J')
    assert len(stream.getvalue().splitlines()) == 1
    [record] = lines(stream)
    assert record["attributes"]["sentinel.log.sanitised"] is True


def test_bad_format_arguments_do_not_raise() -> None:
    stream = io.StringIO()
    handler = SentinelHandler("sentinel-cti", "0.1.0", stream=stream)
    # Built by hand: a format string with too few arguments, as a buggy caller would log it.
    bad = logging.LogRecord("x", logging.INFO, __file__, 1, "%s and %s", ("only one",), None)
    handler.handle(bad)
    [record] = lines(stream)
    assert record["body"] == "%s and %s"


def test_configure_is_idempotent_and_reads_the_level(monkeypatch: pytest.MonkeyPatch) -> None:
    root = logging.getLogger()
    before = list(root.handlers), root.level
    stream = io.StringIO()
    monkeypatch.setenv("SENTINEL_LOG", "warn")
    try:
        configure("sentinel-analysis", "0.1.0", stream=stream)
        configure("sentinel-analysis", "0.1.0", stream=stream)
        assert sum(isinstance(h, SentinelHandler) for h in root.handlers) == 1
        assert root.level == logging.WARNING
        logging.getLogger("x").info("dropped")
        logging.getLogger("x").warning("kept")
        assert [r["body"] for r in lines(stream)] == ["kept"]
    finally:
        for h in [h for h in root.handlers if isinstance(h, SentinelHandler)]:
            root.removeHandler(h)
        root.handlers[:] = before[0]
        root.setLevel(before[1])
        logging.captureWarnings(capture=False)


def test_invalid_service_name_is_refused() -> None:
    with pytest.raises(ValueError, match="service name"):
        SentinelHandler("Not Valid", "0.1.0")


# --- H1: the handler never raises at the call site -----------------------------------------


class Boom:
    """An object whose text conversion fails."""

    def __str__(self) -> str:
        raise RuntimeError("CONTENT-MARKER")

    __repr__ = __str__


def test_mapping_format_mismatch_does_not_raise(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    only_sentinel(logger)
    logger.info("%(user)s", {"usr": 1})  # KeyError inside getMessage
    [record] = lines(stream)
    assert record["body"] == "%(user)s"


def test_argument_whose_str_raises_does_not_raise(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    only_sentinel(logger)
    logger.info("got %s", Boom())
    logger.info(Boom())
    records = lines(stream)
    assert len(records) == 2
    assert "CONTENT-MARKER" not in stream.getvalue()


class FailingNormaliser:
    """Stands in for the Rust binding failing in a way nobody foresaw."""

    def line(self, raw_json: str, observed_unix_nano: int) -> str:
        del raw_json, observed_unix_nano
        raise RuntimeError("CONTENT-MARKER")


def test_normaliser_failure_writes_the_fallback_line(
    logged: tuple[logging.Logger, io.StringIO], monkeypatch: pytest.MonkeyPatch
) -> None:
    logger, stream = logged
    [handler] = [h for h in logger.handlers if isinstance(h, SentinelHandler)]
    monkeypatch.setattr(handler, "_normaliser", FailingNormaliser())
    logger.critical("incident dropped")
    [line] = stream.getvalue().splitlines()
    assert "CONTENT-MARKER" not in line
    assert json.loads(line)["severity_text"] in {"ERROR", "FATAL"}


# --- M1: object text never reaches the body ------------------------------------------------


class Sneaky(str):
    """A str subclass whose __str__ is event content."""

    __slots__ = ()

    def __str__(self) -> str:
        return "CONTENT-MARKER"


def test_objects_in_the_message_become_their_type_name(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    logger.info(Opaque())
    logger.info("got %s", Opaque())
    logger.info("got %s and %r", ["a"], Opaque())
    logger.info("%(event)s", {"event": Opaque()})
    logger.info("%s", {"user": "x"})
    logger.info("%s", Sneaky("ok"))
    logger.info(Sneaky("plain"))
    assert "CONTENT-MARKER" not in stream.getvalue()
    assert [r["body"] for r in lines(stream)] == [
        "<Opaque>",
        "got <Opaque>",
        "got <list> and '<Opaque>'",
        "<Opaque>",
        "<dict>",
        "ok",
        "plain",
    ]


def test_scalar_arguments_keep_stdlib_formatting(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    logger.info("n=%d f=%.1f s=%s b=%s none=%s", 3, 1.5, "x", True, None)
    logger.info("%(count)d records", {"count": 7})
    assert [r["body"] for r in lines(stream)] == ["n=3 f=1.5 s=x b=True none=None", "7 records"]


# --- M2: what the handler sends is always readable, and every fallback is schema-valid ------

UNREADABLE = "log record could not be read (input withheld)"


def test_lone_surrogates_and_non_str_keys_still_make_a_record(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    # A surrogate-escaped file name (os.fsdecode of invalid UTF-8) in the message and an extra.
    extra = cast("dict[str, object]", {"file_name": "x\udcff", 7: "seven"})
    logger.warning("bad \udc80 file", extra=extra)
    [record] = lines(stream)
    assert record["body"] == "bad \ufffd file"
    assert record["severity_text"] == "WARN"
    assert record["attributes"]["file_name"] == "x\ufffd"
    assert record["attributes"]["sentinel.log.dropped_attributes"] == 1


def test_the_normaliser_fallback_is_schema_valid(
    logged: tuple[logging.Logger, io.StringIO], monkeypatch: pytest.MonkeyPatch
) -> None:
    logger, stream = logged
    [handler] = [h for h in logger.handlers if isinstance(h, SentinelHandler)]
    monkeypatch.setattr(handler, "_normaliser", FailingNormaliser())
    logger.critical("incident dropped")
    handler.handleError(logging.makeLogRecord({"msg": "x"}))
    records = lines(stream)  # validates each line against the schema
    assert len(records) == 2
    assert all(r["resource"]["service.name"] == "sentinel-cti" for r in records)


def test_the_static_fallback_is_schema_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken:
        def __init__(self, service_name: str, service_version: str) -> None:
            del service_name, service_version

        def line(self, raw_json: str, observed_unix_nano: int) -> str:
            del raw_json, observed_unix_nano
            raise RuntimeError("CONTENT-MARKER")

    monkeypatch.setattr("sentinel_log.handler.Normaliser", Broken)
    stream = io.StringIO()
    handler = SentinelHandler("sentinel-cti", "0.1.0", stream=stream)
    handler.handle(logging.makeLogRecord({"msg": "x", "levelno": logging.ERROR}))
    [record] = lines(stream)
    assert record["severity_text"] == "ERROR"
    assert "CONTENT-MARKER" not in stream.getvalue()


# --- M3: one long field never discards the record -----------------------------------------


def test_a_huge_extra_keeps_the_message_and_severity(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    iid = "incident--0b6f1c1e-4f0a-5d7e-9c3a-2d1e0f9a8b7c"
    logger.critical("incident %s dropped", iid, extra={"reason": "x" * 70_000})
    logger.critical("y" * 100_000)
    first, second = lines(stream)
    assert first["severity_text"] == "FATAL"
    assert first["body"] == f"incident {iid} dropped"
    assert len(first["attributes"]["reason"]) == 257
    assert first["attributes"]["sentinel.log.truncated"] is True
    assert second["severity_text"] == "FATAL"
    assert len(second["body"]) == 1025


def test_worst_case_input_stays_under_the_cap(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    # Astral characters cost 12 bytes each once escaped; long keys are dropped, not sent.
    extra: dict[str, object] = {f"k{n:02}_" + "a" * 58: "\U0001f600" * 300 for n in range(40)}
    extra["b" * 10_000] = 1
    logger.critical("\U0001f600" * 5_000, extra=extra)
    [record] = lines(stream)
    assert record["body"] != UNREADABLE
    assert record["severity_text"] == "FATAL"
    assert record["attributes"]["sentinel.log.dropped_attributes"] == 9
    assert record["attributes"]["sentinel.log.truncated"] is True
    assert record["attributes"]["k00_" + "a" * 58] == "<str withheld>"
    assert len(record["body"]) == 1025


def test_keys_the_normaliser_would_drop_are_not_sent() -> None:
    # Re-review L-5: ASCII control characters escape to six bytes each, so 32 such keys with
    # values just under the withholding size pushed the input over the cap. Only keys the
    # normaliser accepts (lowercase dotted words) are sent; the rest are only counted.
    fields: dict[str, object] = {
        "\x01" * 62 + f"{n:02}": "\U0001f600" * 85 for n in range(MAX_ATTRIBUTES)
    }
    fields.update(
        {
            "name": "\U0001f600" * 200,
            "msg": "\U0001f600" * 5_000,
            "levelno": logging.CRITICAL,
            "trace_id": "\U0001f600" * 400,
            "span_id": "\U0001f600" * 400,
            "Upper": 1,
            "a..b": 2,
            "1st": 3,
            "ok.key_1": 4,
        }
    )
    raw = json.loads(raw_json(logging.makeLogRecord(fields)))
    assert len(raw_json(logging.makeLogRecord(fields)).encode()) <= MAX_INPUT_BYTES
    assert raw["attributes"] == {"ok.key_1": 4}
    assert raw["dropped_attributes"] == MAX_ATTRIBUTES + 3


def test_exception_type_survives_a_full_set_of_extras(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged

    def fail() -> None:
        raise ValueError

    try:
        fail()
    except ValueError:
        logger.exception("failed", extra={f"a{n:02}": n for n in range(32)})
    [record] = lines(stream)
    assert record["attributes"]["exception.type"] == "ValueError"
    assert record["attributes"]["sentinel.log.dropped_attributes"] == 1


# --- M7: every invisible character is neutralised ------------------------------------------


def test_tag_and_format_characters_are_neutralised(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    # Tag characters spell hidden text ("IGNORE"); U+2061 and U+3164 render as nothing.
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "IGNORE")
    logger.info("ok%s\u2061\u3164", hidden, extra={"note": "a\u00adb"})
    [record] = lines(stream)  # the schema refuses these characters too
    assert record["body"] == "ok" + "\ufffd" * 8
    assert record["attributes"]["note"] == "a\ufffdb"
    assert record["attributes"]["sentinel.log.sanitised"] is True


# --- M5: credentials are found anywhere, in the body too -----------------------------------


def test_credentials_are_redacted_in_the_body_and_across_the_cut(
    logged: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = logged
    # The `@` that marks the user info falls past the 257 characters a value keeps.
    upstream = "x" * 244 + "amqps://user:" + "p" * 12 + "@mq.corp.example/s"
    logger.warning("auth %s rejected", "Bearer abc.def", extra={"upstream": upstream})
    [record] = lines(stream)
    assert record["body"] == "auth [redacted] rejected"
    assert record["attributes"]["upstream"] == "[redacted]"
    assert "pppp" not in stream.getvalue()


# --- L1: odd level numbers never lower severity --------------------------------------------


def test_huge_and_negative_levels_map_to_fatal_and_trace() -> None:
    stream = io.StringIO()
    handler = SentinelHandler("sentinel-cti", "0.1.0", stream=stream)
    for levelno in (10**30, 10**5000, 2**64, 51, -5, -(10**30)):
        handler.handle(logging.makeLogRecord({"msg": "m", "levelno": levelno}))
    assert [r["severity_text"] for r in lines(stream)] == [
        "FATAL",
        "FATAL",
        "FATAL",
        "FATAL",
        "TRACE",
        "TRACE",
    ]


# --- L5: warnings are captured only on request ---------------------------------------------


def test_configure_leaves_warnings_alone_unless_asked() -> None:
    root = logging.getLogger()
    before = list(root.handlers), root.level, warnings.showwarning
    stream = io.StringIO()
    try:
        configure("sentinel-analysis", "0.1.0", stream=stream)
        # A warning's text quotes the source line that raised it: not captured by default.
        assert warnings.showwarning is before[2]
        configure("sentinel-analysis", "0.1.0", stream=stream, capture_warnings=True)
        assert warnings.showwarning is not before[2]
    finally:
        logging.captureWarnings(capture=False)
        for h in [h for h in root.handlers if isinstance(h, SentinelHandler)]:
            root.removeHandler(h)
        root.handlers[:] = before[0]
        root.setLevel(before[1])
    assert warnings.showwarning is before[2]
