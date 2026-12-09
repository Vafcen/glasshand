"""The one sanitiser for untrusted text (THREAT_MODEL.md §5.6, DESIGN.md §4).

Names, values and titles come from applications and web pages. Whatever they contain must not be
able to forge a view line, an id or the header line. ``untrusted`` is the only way such text enters
a view line; the caller always wraps the result in double quotes. Guarantees of the output:

* no line break of any kind and no other control/format/unassigned/surrogate character (Unicode
  category ``C*``, which includes the bidi controls and zero-width characters), nor ``Zl``/``Zp``:
  each becomes a space, or ``⏎`` for line breaks in multi-line mode (values);
* runs of whitespace collapsed, leading/trailing whitespace removed, text in NFC;
* no ``"`` (becomes ``'``) and no backslash (becomes ``/``), so the text can neither close its
  quotes nor escape them;
* at most ``limit`` characters, the last one being ``…`` when the text was cut;
* it never starts with ``#`` (a leading ``#`` becomes the full-width U+FF03) and never starts like
  an element, window or screen id: ``e12`` becomes ``e_12`` (``[ews]`` followed by any numeric
  character, superscripts and other scripts included).

The last rule is defence in depth: text inside quotes never starts a line, but a reader that sees a
name beginning with ``# `` or ``e12 btn`` could still be misled. Look-alike quote characters
(``“``, ``″``) are left alone: they cannot close an ASCII quote.

``clean`` is the same without the start-of-text rule, for internal tokens such as ids and classes.
"""

import re
import unicodedata

NAME_LIMIT = 60
VALUE_LIMIT = 80
NEWLINE_MARK = "⏎"
ELLIPSIS = "…"

_LINE_BREAK = r"\r\n|[\n\r\v\f\x85\u2028\u2029]"
_BREAK_RUN = re.compile(rf"\s*(?:{_LINE_BREAK})\s*")
_BREAK = re.compile(_LINE_BREAK)


def _replace_controls(text: str) -> str:
    return "".join(
        " " if (cat := unicodedata.category(ch))[0] == "C" or cat in {"Zl", "Zp"} else ch
        for ch in text
    )


def _normalise(text: str, *, multiline: bool) -> str:
    text = unicodedata.normalize("NFC", text).strip()
    if multiline:
        text = _BREAK_RUN.sub(NEWLINE_MARK, text)
    text = _replace_controls(text).replace('"', "'").replace("\\", "/")
    return " ".join(text.split())


def _truncate(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) > limit:
        return text[: limit - 1].rstrip() + ELLIPSIS
    return text


def _guard_start(text: str) -> str:
    if text.startswith("#"):
        return "\uff03" + text[1:]
    if text[:1].lower() in {"e", "w", "s"} and text[1:2].isnumeric():
        return text[:1] + "_" + text[1:]  # numeric look-alikes too (superscripts, other scripts)
    return text


def clean(text: str, limit: int) -> str:
    """One safe line without quotes, for internal tokens (ids, classes, titles in summaries)."""
    return _truncate(_normalise(text, multiline=False), limit)


def untrusted(text: str, limit: int, *, multiline: bool = False) -> str:
    """Untrusted text made safe to sit inside the quotes of one view line.

    ``multiline=True`` is the value mode: line breaks become ``⏎`` instead of spaces.
    """
    return _truncate(_guard_start(_normalise(text, multiline=multiline)), limit)


def untrusted_name(text: str) -> str:
    """A node name: ``untrusted`` with the name limit."""
    return untrusted(text, NAME_LIMIT)


def untrusted_value(text: str) -> str:
    """A node value: ``untrusted`` in value mode with the value limit."""
    return untrusted(text, VALUE_LIMIT, multiline=True)


def text_summary(raw: str) -> str:
    """``(N lines, M chars)`` for multi-line text, computed on the raw text."""
    pieces = _BREAK.split(raw)
    if len(pieces) > 1 and pieces[-1] == "":
        pieces.pop()
    lines = 0 if not raw else len(pieces)
    return f"({lines} lines, {len(raw)} chars)"
