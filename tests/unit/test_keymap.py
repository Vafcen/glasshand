"""Keymap planning over fixture mappings for the ``us`` and ``es`` layouts.

The fixtures are NOT captured from a server: they are written by hand from the documented xkb
symbols files (``us`` and ``es``, evdev keycodes, layout position of each key), keeping only the
typing keys. The integration test (tests/integration/test_keymap_xvfb.py) checks the same
characters against the real mappings read from Xvfb, which is what validates these fixtures.
"""

import re
from pathlib import Path

import pytest

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.input import keymap
from glasshand.input.keymap import (
    KEYSYM_ISO_LEVEL3_SHIFT,
    KEYSYM_RETURN,
    KEYSYM_SHIFT_L,
    KEYSYM_TAB,
    Keymap,
    KeyStroke,
)
from glasshand.x11.connection import KeyboardMapping

MIN_KEYCODE = 8
MAX_KEYCODE = 255
SHIFT_KEYCODE = 50
RALT_KEYCODE = 108
TAB_KEYCODE = 23
RETURN_KEYCODE = 36

DEAD_ACUTE = 0xFE51
DEAD_GRAVE = 0xFE50
EURO_SIGN = 0x20AC


def _syms(*cols: str | int) -> tuple[int, ...]:
    return tuple(ord(c) if isinstance(c, str) else c for c in cols)


def _make(rows: dict[int, tuple[int, ...]]) -> KeyboardMapping:
    keysyms = tuple(rows.get(code, ()) for code in range(MIN_KEYCODE, MAX_KEYCODE + 1))
    return KeyboardMapping(MIN_KEYCODE, MAX_KEYCODE, keysyms)


def _us_rows() -> dict[int, tuple[int, ...]]:
    rows: dict[int, tuple[int, ...]] = {}
    groups = (
        (49, "`1234567890-=", "~!@#$%^&*()_+"),  # 49, 10..21
        (24, "qwertyuiop[]", "QWERTYUIOP{}"),
        (38, "asdfghjkl;'", 'ASDFGHJKL:"'),
        (52, "zxcvbnm,./", "ZXCVBNM<>?"),
    )
    codes = [
        [49, *range(10, 22)],
        list(range(24, 36)),
        list(range(38, 49)),
        list(range(52, 62)),
    ]
    for (_, low, high), keycodes in zip(groups, codes, strict=True):
        for code, lo, hi in zip(keycodes, low, high, strict=True):
            rows[code] = _syms(lo, hi, 0, 0, 0, 0)
    rows[51] = _syms("\\", "|")  # a short row on purpose
    rows[65] = _syms(" ", " ")
    rows[TAB_KEYCODE] = _syms(KEYSYM_TAB)
    rows[RETURN_KEYCODE] = _syms(KEYSYM_RETURN)
    rows[SHIFT_KEYCODE] = _syms(KEYSYM_SHIFT_L)
    rows[RALT_KEYCODE] = _syms(0xFFEA)  # Alt_R: no ISO_Level3_Shift on plain `us`
    return rows


def _es_rows() -> dict[int, tuple[int, ...]]:
    rows = _us_rows()
    rows.update(
        {
            49: _syms(0xBA, 0xAA, 0, 0, "\\"),  # masculine ordfeminine, AltGr: backslash
            10: _syms("1", "!", 0, 0, "|", 0xA1),
            11: _syms("2", '"', 0, 0, "@", 0xBD),
            12: _syms("3", 0xB7, 0, 0, "#", 0xA3),
            13: _syms("4", "$", 0, 0, "~"),
            14: _syms("5", "%"),
            15: _syms("6", "&", 0, 0, 0xAC),
            16: _syms("7", "/"),
            17: _syms("8", "("),
            18: _syms("9", ")"),
            19: _syms("0", "="),
            20: _syms("'", "?", 0, 0, "\\", 0xBF),
            21: _syms(0xA1, 0xBF),  # exclamdown, questiondown
            26: _syms("e", "E", 0, 0, EURO_SIGN, 0xA2),
            34: _syms(DEAD_GRAVE, 0xFE52, 0, 0, "["),
            35: _syms("+", "*", 0, 0, "]"),
            47: _syms(0xF1, 0xD1),  # ntilde, Ntilde
            48: _syms(DEAD_ACUTE, 0xFE57, 0, 0, "{"),
            51: _syms(0xE7, 0xC7, 0, 0, "}"),  # ccedilla, Ccedilla
            59: _syms(",", ";"),
            60: _syms(".", ":"),
            61: _syms("-", "_"),
            94: _syms("<", ">", 0, 0, "|"),
            RALT_KEYCODE: _syms(KEYSYM_ISO_LEVEL3_SHIFT),
        }
    )
    return rows


@pytest.fixture(scope="module")
def us() -> Keymap:
    return Keymap(_make(_us_rows()))


@pytest.fixture(scope="module")
def es() -> Keymap:
    return Keymap(_make(_es_rows()))


def test_modifier_keycodes_found(us: Keymap, es: Keymap) -> None:
    assert us.shift_keycode == SHIFT_KEYCODE
    assert us.level3_keycode is None
    assert es.shift_keycode == SHIFT_KEYCODE
    assert es.level3_keycode == RALT_KEYCODE


def test_us_ascii_levels(us: Keymap) -> None:
    assert us.stroke_for("a") == KeyStroke(38, False, False)
    assert us.stroke_for("A") == KeyStroke(38, True, False)
    assert us.stroke_for("1") == KeyStroke(10, False, False)
    assert us.stroke_for("!") == KeyStroke(10, True, False)
    assert us.stroke_for("@") == KeyStroke(11, True, False)
    assert us.stroke_for("\\") == KeyStroke(51, False, False)
    assert us.stroke_for("|") == KeyStroke(51, True, False)
    assert us.stroke_for(" ") == KeyStroke(65, False, False)


def test_every_printable_ascii_char_mappable_on_us(us: Keymap) -> None:
    text = "".join(chr(code) for code in range(0x20, 0x7F))
    assert len(us.plan(text)) == len(text)


def test_newline_and_tab(us: Keymap) -> None:
    assert us.plan("\n\t") == [
        KeyStroke(RETURN_KEYCODE, False, False),
        KeyStroke(TAB_KEYCODE, False, False),
    ]


def test_es_latin1_letters_and_punctuation(es: Keymap) -> None:
    assert es.stroke_for("ñ") == KeyStroke(47, False, False)
    assert es.stroke_for("Ñ") == KeyStroke(47, True, False)
    assert es.stroke_for("ç") == KeyStroke(51, False, False)
    assert es.stroke_for("Ç") == KeyStroke(51, True, False)
    assert es.stroke_for("¡") == KeyStroke(21, False, False)
    assert es.stroke_for("¿") == KeyStroke(21, True, False)


def test_es_altgr_characters(es: Keymap) -> None:
    assert es.stroke_for("@") == KeyStroke(11, False, True)
    assert es.stroke_for("€") == KeyStroke(26, False, True)  # legacy EuroSign keysym 0x20AC
    assert es.stroke_for("¢") == KeyStroke(26, True, True)  # AltGr + Shift


def test_lowest_level_wins_over_lower_keycode(es: Keymap) -> None:
    # "¡" is on level 2 of keycode 10 and level 1 of keycode 21: level 1 wins despite keycode.
    assert es.stroke_for("¡") == KeyStroke(21, False, False)
    # "|" is AltGr on 10 (lower keycode) and AltGr on 94: same rank, lowest keycode wins.
    assert es.stroke_for("|") == KeyStroke(10, False, True)


def test_us_has_no_altgr_so_level3_chars_are_unmappable(us: Keymap) -> None:
    for char in "ñ€":
        assert us.stroke_for(char) is None


def test_level3_strokes_dropped_without_level3_key() -> None:
    rows = _es_rows()
    rows[RALT_KEYCODE] = _syms(0xFFEA)
    assert Keymap(_make(rows)).stroke_for("@") is None


def test_shift_strokes_dropped_without_shift_key() -> None:
    rows = _us_rows()
    del rows[SHIFT_KEYCODE]
    keymap_no_shift = Keymap(_make(rows))
    assert keymap_no_shift.shift_keycode is None
    assert keymap_no_shift.stroke_for("a") is not None
    assert keymap_no_shift.stroke_for("A") is None


def test_dead_key_composed_characters_are_unmappable(us: Keymap, es: Keymap) -> None:
    for layout in (us, es):
        assert layout.stroke_for("á") is None


def test_unicode_keysym_form(us: Keymap) -> None:
    rows = _us_rows()
    rows[100] = _syms(0x01000000 + 0x4E2D)  # a keysym for U+4E2D
    layout = Keymap(_make(rows))
    assert layout.stroke_for("中") == KeyStroke(100, False, False)
    assert us.stroke_for("中") is None


def test_unmappable_emoji_and_cjk_listed_once(us: Keymap) -> None:
    with pytest.raises(GlasshandError) as info:
        us.plan("a😀b漢😀字")
    assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
    assert info.value.message == "no key produces: 😀 漢 字"


def test_unmappable_control_characters_described_safely(us: Keymap) -> None:
    with pytest.raises(GlasshandError) as info:
        us.plan("a\x00\x1b\x7f\x85\ud800\r")
    message = info.value.message
    assert "\n" not in message
    assert message == ("no key produces: U+0000 U+001B U+007F U+0085 U+D800 U+000D")


def test_plan_empty_text_and_order(us: Keymap) -> None:
    assert us.plan("") == []
    assert us.plan("aA") == [KeyStroke(38, False, False), KeyStroke(38, True, False)]


def test_stroke_for_rejects_non_single_characters(us: Keymap) -> None:
    assert us.stroke_for("") is None
    assert us.stroke_for("ab") is None


def test_out_of_range_code_point_is_unmappable(us: Keymap) -> None:
    assert us.stroke_for(chr(0x10FFFF)) is None


def test_beyond_unicode_keysym_limits_never_look_up_wrong_keysym() -> None:
    rows = _us_rows()
    rows[100] = _syms(0x80)  # C1 control as a keysym must not make U+0080 typeable
    assert Keymap(_make(rows)).stroke_for("\x80") is None


def test_mapping_is_not_modified() -> None:
    mapping = _make(_es_rows())
    before = repr(mapping)
    Keymap(mapping).plan("ñ@€ Ç\n")
    assert repr(mapping) == before


def test_source_has_no_remapping_code() -> None:
    source = Path(keymap.__file__).read_text(encoding="utf-8")
    forbidden = re.compile(
        r"change_keyboard_mapping|ChangeKeyboardMapping|set_modifier_mapping|"
        r"SetModifierMapping|XkbSetMap|setxkbmap|xmodmap|subprocess|os\.system",
        re.IGNORECASE,
    )
    assert forbidden.findall(source) == []
