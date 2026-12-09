"""Unit tests for user-activity detection, with a fake event source."""

import pytest

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.guardian.activity import ActivityMonitor, is_xtest_device
from glasshand.x11.connection import InputDevice, InputEvent, InputEventKind

XTEST_PTR = InputDevice(4, "Virtual core XTEST pointer", "slave_pointer", True)
XTEST_KBD = InputDevice(5, "Virtual core XTEST keyboard", "slave_keyboard", True)
MOUSE = InputDevice(9, "Logitech USB Mouse", "slave_pointer", True)


class FakeSource:
    def __init__(self, devices: tuple[InputDevice, ...]) -> None:
        self.devices = devices
        self.pending: list[InputEvent] = []
        self.listings = 0

    def input_devices(self) -> tuple[InputDevice, ...]:
        self.listings += 1
        return self.devices

    def drain_input_events(self) -> tuple[InputEvent, ...]:
        events, self.pending = tuple(self.pending), []
        return events

    def input_fd(self) -> int:
        return 42


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def ev(kind: InputEventKind, source: int) -> InputEvent:
    return InputEvent(kind, source)


def make(*devices: InputDevice) -> tuple[ActivityMonitor, FakeSource, Clock]:
    source = FakeSource(devices)
    clock = Clock()
    return ActivityMonitor(source, clock=clock), source, clock


def test_idle_without_events() -> None:
    monitor, _, _ = make(XTEST_PTR, MOUSE)
    monitor.check()
    assert not monitor.user_active()


def test_physical_event_blocks_for_three_seconds_then_clears() -> None:
    monitor, source, clock = make(XTEST_PTR, MOUSE)
    source.pending = [ev(InputEventKind.MOTION, MOUSE.device_id)]
    with pytest.raises(GlasshandError) as info:
        monitor.check()
    assert info.value.code is ErrorCode.USER_ACTIVE
    clock.now += 2.9
    with pytest.raises(GlasshandError):
        monitor.check()
    clock.now += 0.1
    monitor.check()
    assert not monitor.user_active()


def test_new_physical_event_extends_the_window() -> None:
    monitor, source, clock = make(MOUSE)
    source.pending = [ev(InputEventKind.KEY, MOUSE.device_id)]
    monitor.poll()
    clock.now += 2.0
    source.pending = [ev(InputEventKind.BUTTON, MOUSE.device_id)]
    monitor.poll()
    clock.now += 2.0
    assert monitor.user_active()
    assert monitor.user_active(clock.now + 1.5) is False


def test_xtest_events_never_trigger() -> None:
    monitor, source, _ = make(XTEST_PTR, XTEST_KBD, MOUSE)
    source.pending = [
        ev(InputEventKind.KEY, XTEST_KBD.device_id),
        ev(InputEventKind.MOTION, XTEST_PTR.device_id),
        ev(InputEventKind.BUTTON, XTEST_PTR.device_id),
    ]
    monitor.check()


def test_hierarchy_change_reclassifies_hot_plugged_devices() -> None:
    monitor, source, _ = make(XTEST_PTR, MOUSE)
    new_kbd = InputDevice(12, "Virtual core XTEST keyboard", "slave_keyboard", True)
    source.devices = (XTEST_PTR, MOUSE, new_kbd)
    source.pending = [
        ev(InputEventKind.HIERARCHY, 0),
        ev(InputEventKind.KEY, new_kbd.device_id),
    ]
    monitor.check()
    assert source.listings == 2


def test_unknown_device_is_treated_as_physical() -> None:
    monitor, source, _ = make(XTEST_PTR)
    source.pending = [ev(InputEventKind.MOTION, 77)]
    with pytest.raises(GlasshandError):
        monitor.check()


def test_removed_xtest_device_stops_being_ignored() -> None:
    monitor, source, _ = make(XTEST_PTR)
    source.devices = ()
    source.pending = [ev(InputEventKind.HIERARCHY, 0), ev(InputEventKind.MOTION, 4)]
    with pytest.raises(GlasshandError):
        monitor.check()


@pytest.mark.parametrize(
    ("name", "use", "expected"),
    [
        ("Virtual core XTEST pointer", "slave_pointer", True),
        ("Virtual core XTEST keyboard", "slave_keyboard", True),
        ("Acme XTEST Mouse", "slave_pointer", False),  # merely contains XTEST
        ("virtual core xtest pointer", "slave_pointer", False),  # case differs
        ("Virtual core XTEST pointer ", "slave_pointer", False),  # not exact
        ("Virtual core XTEST pointer", "master_pointer", False),  # not a slave
        ("Virtual core XTEST pointer", "floating_slave", False),
    ],
)
def test_xtest_classification_is_exact(name: str, use: str, expected: bool) -> None:
    assert is_xtest_device(InputDevice(1, name, use, True)) is expected


def test_odd_xtest_name_counts_as_physical() -> None:
    odd = InputDevice(20, "Acme XTEST Mouse", "slave_pointer", True)
    monitor, source, _ = make(XTEST_PTR, odd)
    source.pending = [ev(InputEventKind.MOTION, odd.device_id)]
    with pytest.raises(GlasshandError):
        monitor.check()


def test_fileno_and_default_clock() -> None:
    source = FakeSource((MOUSE,))
    monitor = ActivityMonitor(source)
    assert monitor.fileno() == 42
    source.pending = [ev(InputEventKind.KEY, MOUSE.device_id)]
    monitor.poll()
    assert monitor.user_active()
