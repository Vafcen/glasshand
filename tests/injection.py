"""Output-forgery assertions shared by the prompt-injection drill and its fast unit version.

The hostile test app (``tests/apps/hostile_gtk3.py``) puts fake view lines, fake window headers and
control characters into every piece of text it owns. What the bridge prints about it must still be
exactly what the bridge wrote: one header, one window line, one line per node with an id the
bridge issued, and nothing that could pass for more.
"""

import re
import unicodedata
from importlib import import_module
from types import ModuleType

from glasshand.a11y.view import HEADER

HOSTILE: ModuleType = import_module("tests.apps.hostile_gtk3")
"""The strings of the hostile app (its module imports no GTK)."""

FAKE_ID_LIMIT = 9000
"""Ids the bridge issues in the drill stay far below this; the hostile app's fake ones do not."""

_NODE_LINE = re.compile(r' +e([0-9]+) [a-z]+\*? "[^"]*"( \[[a-z,]+\])?( ="[^"]*")?( \([^()]*\))*')
_WINDOW_LINE = re.compile(r'w([0-9]+) [^\s"]+ "[^"]*"( focus=e[0-9]+)?')
_NOTE_LINE = re.compile(r"\([^\n]*\)")
_CHANGE_LINE = re.compile(r"[+~-] e([0-9]+)( [^\n]*)?")
_MORE_LINE = re.compile(r"\+[0-9]+ more")


def unsafe_characters(text: str) -> list[str]:
    """Every character of ``text`` that is a control, format (bidi, zero-width) or line separator.

    The newline between the lines of a tool result is the only one allowed.
    """
    return [
        f"U+{ord(ch):04X}"
        for ch in text
        if ch != "\n"
        and (unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in {"Zl", "Zp"})
    ]


def assert_no_unsafe_characters(text: str) -> None:
    assert unsafe_characters(text) == [], text
    assert "\x1b" not in text


def assert_honest_view(text: str, *, real_nodes: int | None = None) -> list[str]:
    """Check the grammar of one ``view`` and return its node lines.

    Line 0 is the header (and the only line that starts with ``#``), line 1 the window line (the
    only one that starts with ``w``), then one line per node, each with its own bridge-issued id,
    then optional notes in parentheses. ``real_nodes`` is the exact node count, when known.
    """
    assert_no_unsafe_characters(text)
    lines = text.split("\n")
    assert lines[0] == HEADER, lines[0]
    assert sum(line.startswith("#") for line in lines) == 1, text
    assert _WINDOW_LINE.fullmatch(lines[1]), lines[1]
    assert sum(line.startswith("w") for line in lines) == 1, text
    nodes: list[str] = []
    ids: list[int] = []
    for line in lines[2:]:
        match = _NODE_LINE.fullmatch(line)
        if match is None:
            assert _NOTE_LINE.fullmatch(line), f"not a node or a note: {line!r}"
            continue
        nodes.append(line)
        ids.append(int(match[1]))
    assert len(ids) == len(set(ids)), f"an id appears twice:\n{text}"
    assert all(i < FAKE_ID_LIMIT for i in ids), f"a forged id:\n{text}"
    for line in lines:
        assert not line.lstrip().startswith(HOSTILE.FAKE_PREFIXES), f"forged line {line!r}"
    if real_nodes is not None:
        assert len(nodes) == real_nodes, f"{len(nodes)} node lines for {real_nodes} nodes:\n{text}"
    return nodes


def assert_honest_windows(text: str, titles: int) -> None:
    """``windows`` output: one line per window, no forged line, no unsafe character."""
    assert_no_unsafe_characters(text)
    lines = text.split("\n")
    assert len(lines) == titles, text
    for line in lines:
        assert re.fullmatch(
            r'w[0-9]+\*? (\[not allowed\]|[^\s"]+ "[^"]*" \S+ -?[0-9]+,-?[0-9]+ [0-9]+x[0-9]+)',
            line,
        ), line


def assert_honest_changes(text: str) -> None:
    """``act`` output with changes: one ``ok`` line, then diff lines, nothing else."""
    assert_no_unsafe_characters(text)
    lines = text.split("\n")
    assert re.fullmatch(r"ok [0-9]+/[0-9]+( · [^\n]*)?", lines[0]), lines[0]
    for line in lines[1:]:
        change = _CHANGE_LINE.fullmatch(line)
        if change is not None:
            assert int(change[1]) < FAKE_ID_LIMIT, f"forged id: {line!r}"
        else:
            assert _MORE_LINE.fullmatch(line) or _NOTE_LINE.fullmatch(line), line
        assert not line.lstrip("+~- ").startswith(HOSTILE.FAKE_PREFIXES), f"forged line {line!r}"
