"""Character -> key stroke planning over the CURRENT keyboard mapping (DESIGN.md section 5).

This module is pure logic: it reads a ``KeyboardMapping`` and never changes anything. There is
deliberately no code path that remaps a keycode (no request that rewrites the table and no spare
keycode trick); a character the current layout cannot produce is rejected with
``UNMAPPABLE_CHAR`` instead.

X column convention relied on (core protocol ``GetKeyboardMapping``, as filled by xkb):

* column 0 = group 1 level 1 (no modifier)
* column 1 = group 1 level 2 (Shift)
* columns 2, 3 = group 2 levels 1, 2 (ignored: the active group is not switched)
* column 4 = group 1 level 3 (ISO_Level3_Shift, "AltGr")
* column 5 = group 1 level 4 (AltGr + Shift)

Rows shorter than six columns are fine: missing columns simply produce nothing. Caps Lock and
Num Lock state are not modelled; the typer must not rely on them.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import KeyboardMapping

KEYSYM_SHIFT_L = 0xFFE1
KEYSYM_ISO_LEVEL3_SHIFT = 0xFE03
KEYSYM_RETURN = 0xFF0D
KEYSYM_TAB = 0xFF09

_ASCII_FIRST = 0x20
_ASCII_LAST = 0x7E
_LATIN1_FIRST = 0xA0
_LATIN1_LAST = 0xFF
_SURROGATE_FIRST = 0xD800
_SURROGATE_LAST = 0xDFFF
_UNICODE_KEYSYM_BASE = 0x01000000
_LEGACY_CURRENCY_FIRST = 0x20A0
_LEGACY_CURRENCY_LAST = 0x20AC

# (column, needs_shift, needs_level3), in order of preference (lowest level first).
_COLUMNS: tuple[tuple[int, bool, bool], ...] = (
    (0, False, False),
    (1, True, False),
    (4, False, True),
    (5, True, True),
)


@dataclass(frozen=True, slots=True)
class KeyStroke:
    """Press ``keycode`` with Shift and/or ISO_Level3_Shift held as flagged."""

    keycode: int
    shift: bool
    level3: bool


def _keysym_candidates(char: str) -> tuple[int, ...]:
    """Keysyms that can represent ``char``, most specific first; empty if never typeable."""
    if char == "\n":
        return (KEYSYM_RETURN,)
    if char == "\t":
        return (KEYSYM_TAB,)
    code = ord(char)
    if _ASCII_FIRST <= code <= _ASCII_LAST or _LATIN1_FIRST <= code <= _LATIN1_LAST:
        return (code,)
    if code <= _LATIN1_LAST or _SURROGATE_FIRST <= code <= _SURROGATE_LAST:
        return ()  # other C0/C1 controls, DEL, lone surrogates
    if _LEGACY_CURRENCY_FIRST <= code <= _LEGACY_CURRENCY_LAST:
        # Legacy currency keysyms (e.g. EuroSign 0x20AC) equal the code point; layouts use them.
        return (code, _UNICODE_KEYSYM_BASE + code)
    return (_UNICODE_KEYSYM_BASE + code,)


def _describe(chars: Iterable[str]) -> str:
    return " ".join(ch if ch.isprintable() else f"U+{ord(ch):04X}" for ch in chars)


class Keymap:
    """Lookup from characters to key strokes, built once from one ``KeyboardMapping``."""

    def __init__(self, mapping: KeyboardMapping) -> None:
        self.shift_keycode: int | None = None
        self.level3_keycode: int | None = None
        by_keysym: dict[int, tuple[int, int]] = {}  # keysym -> (rank, keycode)
        for index, row in enumerate(mapping.keysyms):
            keycode = mapping.min_keycode + index
            if self.shift_keycode is None and KEYSYM_SHIFT_L in row:
                self.shift_keycode = keycode
            if self.level3_keycode is None and KEYSYM_ISO_LEVEL3_SHIFT in row:
                self.level3_keycode = keycode
        self._strokes: dict[int, KeyStroke] = {}
        for index, row in enumerate(mapping.keysyms):
            keycode = mapping.min_keycode + index
            for rank, (column, shift, level3) in enumerate(_COLUMNS):
                if column >= len(row) or row[column] == 0:
                    continue
                if (shift and self.shift_keycode is None) or (
                    level3 and self.level3_keycode is None
                ):
                    continue
                keysym = row[column]
                best = by_keysym.get(keysym)
                if best is None or (rank, keycode) < best:
                    by_keysym[keysym] = (rank, keycode)
                    self._strokes[keysym] = KeyStroke(keycode, shift, level3)

    def stroke_for(self, char: str) -> KeyStroke | None:
        """Return the cheapest stroke producing ``char``, or ``None`` if unmappable."""
        if len(char) != 1:
            return None
        for keysym in _keysym_candidates(char):
            stroke = self._strokes.get(keysym)
            if stroke is not None:
                return stroke
        return None

    def plan(self, text: str) -> list[KeyStroke]:
        """Return one stroke per character of ``text``.

        Raises ``GlasshandError(UNMAPPABLE_CHAR)`` naming every character that has no stroke
        (each once, in order of first appearance; the message is sanitised and bounded).
        """
        strokes: list[KeyStroke] = []
        missing: dict[str, None] = {}
        for char in text:
            stroke = self.stroke_for(char)
            if stroke is None:
                missing[char] = None
            else:
                strokes.append(stroke)
        if missing:
            raise GlasshandError(
                ErrorCode.UNMAPPABLE_CHAR,
                f"no key produces: {_describe(missing)}",
            )
        return strokes
