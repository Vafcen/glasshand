"""The bridge's own XTest input never triggers USER_ACTIVE (isolated Xvfb display).

Xvfb has no physical devices, so the positive case (real mouse/keyboard raising USER_ACTIVE)
is covered by the manual checklist, QUALITY.md §6 item 3, and by the unit tests with a fake
source. Only the negative case can be shown here: input injected through XTest from another
connection, which is exactly what the bridge itself does.
"""

import select
from collections.abc import Iterator

import pytest

from glasshand.guardian.activity import ActivityMonitor
from glasshand.x11.connection import InputDevice, InputEvent, XConnection

pytestmark = pytest.mark.integration

KEYCODE = 38
SETTLE_S = 0.3


class _Recording:
    """Passes the connection through to the monitor and remembers what was drained."""

    def __init__(self, conn: XConnection) -> None:
        self._conn = conn
        self.seen: list[InputEvent] = []

    def input_devices(self) -> tuple[InputDevice, ...]:
        return self._conn.input_devices()

    def drain_input_events(self) -> tuple[InputEvent, ...]:
        events = self._conn.drain_input_events()
        self.seen.extend(events)
        return events

    def input_fd(self) -> int:
        return self._conn.input_fd()


@pytest.fixture
def pair(x_display: str) -> Iterator[tuple[XConnection, XConnection]]:
    watcher = XConnection.open(x_display)
    sender = XConnection.open(x_display)
    try:
        watcher.select_input_events()
        yield watcher, sender
    finally:
        sender.close()
        watcher.close()


def test_xtest_devices_exist_and_are_slaves(pair: tuple[XConnection, XConnection]) -> None:
    names = {d.name for d in pair[0].input_devices() if d.use.startswith("slave")}
    assert {"Virtual core XTEST pointer", "Virtual core XTEST keyboard"} <= names


def test_own_xtest_input_is_not_user_activity(pair: tuple[XConnection, XConnection]) -> None:
    watcher, sender = pair
    source = _Recording(watcher)
    monitor = ActivityMonitor(source)
    key_down = button_down = False
    try:
        sender.fake_motion(50, 60)
        sender.fake_motion(80, 90)
        sender.fake_key(KEYCODE, True)
        key_down = True
        sender.fake_key(KEYCODE, False)
        key_down = False
        sender.fake_button(1, True)
        button_down = True
        sender.fake_button(1, False)
        button_down = False
    finally:
        if key_down:
            sender.fake_key(KEYCODE, False)
        if button_down:
            sender.fake_button(1, False)
    select.select([monitor.fileno()], [], [], SETTLE_S)
    monitor.check()  # raises USER_ACTIVE if any event came from a non-XTEST device
    assert source.seen, "raw events were not delivered; the test would prove nothing"
    assert not monitor.user_active()
