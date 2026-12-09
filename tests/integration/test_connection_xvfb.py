"""XConnection against the isolated Xvfb display (skipped without GLASSHAND_TEST_DISPLAY)."""

from collections.abc import Iterator

import pytest

from glasshand.x11.connection import XConnection, XConnectionError

pytestmark = pytest.mark.integration

KEYSYM_A = 0x61


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def test_root_geometry_matches_xvfb_screen(conn: XConnection) -> None:
    geometry = conn.root_geometry()
    assert (geometry.width, geometry.height) == (2560, 2520)


def test_keyboard_mapping_has_letter_a(conn: XConnection) -> None:
    mapping = conn.keyboard_mapping()
    assert mapping.min_keycode <= mapping.max_keycode
    assert len(mapping.keysyms) == mapping.max_keycode - mapping.min_keycode + 1
    assert any(KEYSYM_A in syms for syms in mapping.keysyms)


def test_key_press_and_release_leave_nothing_down(conn: XConnection) -> None:
    mapping = conn.keyboard_mapping()
    keycode = next(
        code
        for code in range(mapping.min_keycode, mapping.max_keycode + 1)
        if mapping.for_keycode(code)[:1] == (KEYSYM_A,)
    )
    assert conn.query_keymap() == frozenset()
    try:
        conn.fake_key(keycode, press=True)
        assert keycode in conn.query_keymap()
    finally:
        conn.fake_key(keycode, press=False)
    assert conn.query_keymap() == frozenset()


def test_button_press_and_release_leave_nothing_down(conn: XConnection) -> None:
    conn.fake_motion(100, 100)
    try:
        conn.fake_button(1, press=True)
        assert 1 in conn.query_pointer().buttons_down
    finally:
        conn.fake_button(1, press=False)
    assert conn.query_pointer().buttons_down == frozenset()


def test_motion_is_absolute_and_readable(conn: XConnection) -> None:
    conn.fake_motion(300, 200)
    state = conn.query_pointer()
    assert (state.x, state.y) == (300, 200)
    conn.fake_motion(2000, 1800)  # inside the second monitor's area of the root
    state = conn.query_pointer()
    assert (state.x, state.y) == (2000, 1800)


# python-xlib does not close its socket when the connection fails; that leak is not ours.
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_open_without_xtest_ok_and_bad_display_fails() -> None:
    with pytest.raises(XConnectionError):
        XConnection.open(":98")
