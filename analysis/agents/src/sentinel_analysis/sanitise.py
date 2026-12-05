"""Output hygiene for model-written text (``ai-security.md``: ATLAS AML.T0077, AML.T0067.000).

Model output is stored on the bundle and rendered by OpenCTI as markdown. A link or image there
can exfiltrate data when it is rendered (an image URL carrying a query string) or lure an analyst
(a link whose text hides its target). :func:`sanitise_text` therefore, until nothing changes:

* removes markdown images entirely, alt text included;
* turns markdown links into their text;
* removes HTML tags, comments and autolinks, including a tag left open at the end of the text.

Then, once, it replaces bare URLs (``scheme://``, ``www.``, ``javascript:``, ``data:``,
``vbscript:``) with :data:`URL_REMOVED`.

The result is stripped, truncated to the field's bound (a replacement can be longer than the URL
it replaces) and never empty: text that was only markup becomes :data:`PLACEHOLDER`.

Known limits (plans/backlog.md, from plan 0002): this is a denylist. Reference-style images and links,
link text with line breaks or nested brackets, protocol-relative ``//host`` URLs and URLs after
``_`` survive it. Escaping markdown metacharacters after stripping must land before any model
provider is wired.
"""

from __future__ import annotations

import re
from typing import Final

URL_REMOVED: Final = "[url removed]"
PLACEHOLDER: Final = "[content removed]"
_MAX_PASSES: Final = 16

# Link and image text holds no brackets, so the innermost one goes first; the target may hold one
# level of parentheses, so ``(javascript:alert(1))`` is consumed whole.
_TARGET: Final = r"\((?:[^()\n]|\([^()\n]*\))*\)"
_IMAGE: Final = re.compile(r"!\[[^\[\]\n]*\]" + _TARGET)
_LINK: Final = re.compile(r"\[([^\[\]\n]*)\]" + _TARGET)
# A tag starts with a letter, ``/``, ``!`` or ``?`` straight after ``<``; an unclosed one runs to
# the end of the text. ``a < b`` is not a tag.
_TAG: Final = re.compile(r"</?[A-Za-z!?][^>]*(?:>|\Z)")
_URL: Final = re.compile(
    r"(?i)(?:\b[a-z][a-z0-9+.-]*://|\bwww\.|\b(?:javascript|vbscript|data):)\S+"
)


def _strip_markup(text: str) -> str:
    text = _IMAGE.sub("", text)
    text = _LINK.sub(r"\1", text)
    return _TAG.sub("", text)


def sanitise_text(text: str, *, max_length: int) -> str:
    """``text`` without links, images, HTML or URLs; non-empty and at most ``max_length`` long."""
    for _ in range(_MAX_PASSES):
        cleaned = _strip_markup(text)
        if cleaned == text:
            break
        text = cleaned
    else:  # still changing: refuse to guess what is left
        return PLACEHOLDER
    # Last, and once: a replacement is followed by whitespace or the end, so it forms no new markup.
    text = _URL.sub(URL_REMOVED, text).strip()[:max_length].rstrip()
    return text or PLACEHOLDER
