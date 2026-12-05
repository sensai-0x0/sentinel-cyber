"""Normalise and decode untrusted text before a model sees it (``ai-security.md``, AML.T0051).

Attackers hide instructions from humans and filters with Unicode tricks and encodings. Two passes:

* :func:`normalise`: NFKC (folds full-width and other compatibility forms), then removes
  zero-width, bidi-control and tag characters. Applied to every string the model will read.
* :func:`decoded_hints`: finds base64 runs, decodes them (UTF-16LE, as PowerShell ``-enc`` uses,
  or UTF-8) and reports the readable ones next to the data, so an encoded payload is analysed as
  what it says rather than as noise. The original stays in place: nothing is removed.

Both return new values and never mutate their input.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from typing import Any, Final

# Soft hyphen, Mongolian vowel separator, zero-width and bidi controls, word joiners, BOM, tags.
# Built from code points so the source itself carries no invisible characters.
_INVISIBLE_RANGES: Final = (
    (0x00AD, 0x00AD),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x2069),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
)
_INVISIBLE: Final = re.compile(
    "[" + "".join(f"\\U{lo:08x}-\\U{hi:08x}" for lo, hi in _INVISIBLE_RANGES) + "]"
)
_BASE64_RUN: Final = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
MAX_HINTS: Final = 50
MAX_HINT_CHARS: Final = 2000
_PRINTABLE_RATIO: Final = 0.9


def normalise(text: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))


def normalise_tree(value: Any) -> Any:  # noqa: ANN401 - JSON tree in, JSON tree out
    """A copy of a JSON tree with every string (keys included) normalised."""
    if isinstance(value, str):
        return normalise(value)
    if isinstance(value, dict):
        return {normalise(str(k)): normalise_tree(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [normalise_tree(v) for v in value]
    return value


def _readable(text: str) -> bool:
    if not text:
        return False
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return printable / len(text) >= _PRINTABLE_RATIO


def decode_base64(run: str) -> tuple[str, str] | None:
    """``(encoding, text)`` if ``run`` decodes to readable text, else ``None``."""
    padded = run + "=" * (-len(run) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    candidates = (("utf-16le", raw), ("utf-8", raw)) if b"\x00" in raw else (("utf-8", raw),)
    for encoding, data in candidates:
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if _readable(text):
            return encoding, normalise(text)[:MAX_HINT_CHARS]
    return None


def _strings(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:  # noqa: ANN401
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, f"{path}.{key}")
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}[{index}]")


def decoded_hints(value: Any) -> list[dict[str, str]]:  # noqa: ANN401 - JSON tree
    """Readable decodings of base64 runs anywhere in ``value``, with their JSON path."""
    hints: list[dict[str, str]] = []
    seen: set[str] = set()
    for path, text in _strings(value):
        for match in _BASE64_RUN.finditer(text):
            run = match.group(0)
            if run in seen:
                continue
            seen.add(run)
            if (decoded := decode_base64(run)) is not None:
                hints.append({"path": path, "encoding": decoded[0], "decoded": decoded[1]})
                if len(hints) >= MAX_HINTS:
                    return hints
    return hints


def obfuscated_paths(value: Any) -> list[str]:  # noqa: ANN401 - JSON tree
    """JSON paths of strings that normalisation changes: hidden characters are a signal too."""
    return [path for path, text in _strings(value) if normalise(text) != text][:MAX_HINTS]
