"""Emergency stop on the isolated Xvfb display: hotkeys sent by a second XTest client, stop file."""

import select
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from glasshand.guardian.hotkey import HotkeyGrabber
from glasshand.guardian.stopfile import StopWatcher, create_stop_file
from glasshand.x11.connection import (
    MASK_LOCK,
    MASK_MOD2,
    XConnection,
    keysym_for_name,
)

pytestmark = pytest.mark.integration

PAUSE_CHORD, END_CHORD = "ctrl+alt+shift+Pause", "ctrl+alt+shift+End"
DEADLINE_S = 0.2
MODIFIERS = ("Control_L", "Alt_L", "Shift_L")


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def sender(x_display: str) -> Iterator[XConnection]:
    """A second client that plays the user; afterwards nothing may be left held."""
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        try:
            assert connection.query_keymap() == frozenset()
        finally:
            connection.close()


def keycode(conn: XConnection, name: str) -> int:
    keysym = keysym_for_name(name)
    mapping = conn.keyboard_mapping()
    for code in range(mapping.min_keycode, mapping.max_keycode + 1):
        if keysym in mapping.for_keycode(code):
            return code
    pytest.fail(f"no keycode for {name}")


def send_chord(sender: XConnection, key: str) -> None:
    pressed: list[int] = []
    try:
        for name in (*MODIFIERS, key):
            code = keycode(sender, name)
            sender.fake_key(code, True)
            pressed.append(code)
    finally:
        for code in reversed(pressed):
            sender.fake_key(code, False)


def wait_for(check: Callable[[], bool], deadline_s: float = DEADLINE_S) -> bool:
    """Poll ``check`` until it is true or the deadline passes."""
    end = time.monotonic() + deadline_s
    while True:
        if check():
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.005)


def wait_readable(grabber: HotkeyGrabber, deadline_s: float = DEADLINE_S) -> bool:
    """The way the guardian loop does it: select on the fd, then poll."""
    end = time.monotonic() + deadline_s
    while (left := end - time.monotonic()) > 0:
        select.select([grabber.fileno()], [], [], left)
        if grabber.poll():
            return True
    return False


def toggle_lock(sender: XConnection, name: str) -> None:
    code = keycode(sender, name)
    sender.fake_key(code, True)
    sender.fake_key(code, False)


@pytest.fixture
def grabber(conn: XConnection) -> Iterator[HotkeyGrabber]:
    hotkeys = HotkeyGrabber(conn, (PAUSE_CHORD, END_CHORD))
    assert hotkeys.start() == (PAUSE_CHORD, END_CHORD)
    assert hotkeys.warnings == ()
    yield hotkeys
    hotkeys.stop()


@pytest.mark.parametrize("key", ["Pause", "End"])
def test_chord_stops_within_200_ms(grabber: HotkeyGrabber, sender: XConnection, key: str) -> None:
    assert grabber.poll() is False
    send_chord(sender, key)
    assert wait_readable(grabber)


def test_other_chord_does_not_stop(grabber: HotkeyGrabber, sender: XConnection) -> None:
    send_chord(sender, "Home")
    time.sleep(0.1)
    assert grabber.poll() is False


def set_locks(sender: XConnection, wanted: dict[str, bool]) -> None:
    """Toggle NumLock/CapsLock until each is in the wanted state, and check it got there."""
    bits = {"Num_Lock": MASK_MOD2, "Caps_Lock": MASK_LOCK}
    for name, on in wanted.items():
        if bool(sender.query_pointer().mask & bits[name]) != on:
            toggle_lock(sender, name)
        assert bool(sender.query_pointer().mask & bits[name]) == on


@pytest.mark.parametrize(
    ("locks", "key"),
    [
        ({"Num_Lock": True, "Caps_Lock": False}, "Pause"),
        ({"Num_Lock": False, "Caps_Lock": True}, "End"),
        ({"Num_Lock": True, "Caps_Lock": True}, "Pause"),
    ],
)
def test_chord_works_with_locks_active(
    grabber: HotkeyGrabber, sender: XConnection, locks: dict[str, bool], key: str
) -> None:
    mask = sender.query_pointer().mask
    original = {"Num_Lock": bool(mask & MASK_MOD2), "Caps_Lock": bool(mask & MASK_LOCK)}
    try:
        set_locks(sender, locks)
        send_chord(sender, key)
        assert wait_readable(grabber)
    finally:
        set_locks(sender, original)


def test_chord_grabbed_by_a_third_client_is_reported_failed(
    x_display: str, conn: XConnection, sender: XConnection
) -> None:
    third = XConnection.open(x_display)
    try:
        pause = keycode(third, "Pause")
        assert third.grab_key(pause, 0x1 | 0x4 | 0x8)  # shift+ctrl+alt, held by the squatter
        hotkeys = HotkeyGrabber(conn, (PAUSE_CHORD, END_CHORD))
        assert hotkeys.start() == (END_CHORD,)
        assert len(hotkeys.warnings) == 1
        assert PAUSE_CHORD in hotkeys.warnings[0]
        hotkeys.stop()
    finally:
        third.close()


def test_stop_file_is_seen_within_200_ms(tmp_path: Path) -> None:
    watcher = StopWatcher(tmp_path / "glasshand" / "STOP")
    assert watcher.poll() is False
    create_stop_file(tmp_path / "glasshand" / "STOP")
    assert wait_for(watcher.poll)
