"""Keymap planning against the real mappings of the isolated Xvfb display (K9, keymap part).

The layout is switched with ``setxkbmap -display <test display>`` and always restored; the
display comes from the ``x_display`` fixture, which refuses anything but the isolated one.
"""

import subprocess
from collections.abc import Iterator

import pytest

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.input.keymap import Keymap
from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

SETXKBMAP_TIMEOUT_S = 15
ASCII = "".join(chr(code) for code in range(0x20, 0x7F)) + "\n\t"
ES_EXTRA = "ñÑçÇ¿¡€@ºª·"
# On the es layout ^ and ` are dead keys (dead_circumflex, dead_grave): no single stroke
# produces them, so the planner must reject them rather than guess a combination.
ES_DEAD = "^`"
UNMAPPABLE = "😀漢字"


def _setxkbmap(display: str, *args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed argv; display is the validated isolated one
        ["setxkbmap", "-display", display, *args],  # noqa: S607 - resolved from PATH in CI
        check=True,
        timeout=SETXKBMAP_TIMEOUT_S,
    )


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()
        _setxkbmap(x_display, "us")


def test_us_layout_maps_ascii_only(x_display: str, conn: XConnection) -> None:
    _setxkbmap(x_display, "us")
    keymap = Keymap(conn.keyboard_mapping())
    assert len(keymap.plan(ASCII)) == len(ASCII)
    for char in "ñ€":
        assert keymap.stroke_for(char) is None


def test_es_layout_maps_latin1_and_altgr(x_display: str, conn: XConnection) -> None:
    _setxkbmap(x_display, "es")
    keymap = Keymap(conn.keyboard_mapping())
    assert keymap.level3_keycode is not None
    typeable = "".join(ch for ch in ASCII if ch not in ES_DEAD) + ES_EXTRA
    assert len(keymap.plan(typeable)) == len(typeable)
    for char in ES_DEAD:
        assert keymap.stroke_for(char) is None
    at = keymap.stroke_for("@")
    assert at is not None
    assert at.level3
    euro = keymap.stroke_for("€")
    assert euro is not None
    assert euro.level3


def test_unmappable_chars_raise_on_both_layouts(x_display: str, conn: XConnection) -> None:
    for layout in ("us", "es"):
        _setxkbmap(x_display, layout)
        keymap = Keymap(conn.keyboard_mapping())
        with pytest.raises(GlasshandError) as info:
            keymap.plan("a" + UNMAPPABLE)
        assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
        for char in UNMAPPABLE:
            assert char in info.value.message


def test_keymap_bytes_identical_before_and_after_planning(
    x_display: str, conn: XConnection
) -> None:
    for layout in ("us", "es"):
        _setxkbmap(x_display, layout)
        before = conn.keyboard_mapping()
        keymap = Keymap(before)
        keymap.plan("Hello, world!\n")
        with pytest.raises(GlasshandError):
            keymap.plan("ñ😀漢")
        assert conn.keyboard_mapping() == before
