"""XInput2 part of the facade, with a fake display (no X server needed)."""

from types import SimpleNamespace
from typing import Any

import pytest
from Xlib.ext import ge, xinput

from glasshand.x11.connection import (
    InputEventKind,
    XConnection,
    XConnectionError,
)

XI_MAJOR = 131


class FakeRoot:
    def __init__(self) -> None:
        self.selected: list[Any] = []

    def xinput_select_events(self, masks: list[Any]) -> None:
        self.selected.append(masks)


class FakeDisplay:
    def __init__(self, *, extensions: set[str], version: tuple[int, int] = (2, 0)) -> None:
        self.extensions = extensions
        self.version = version
        self.root = FakeRoot()
        self.display = SimpleNamespace(
            info=SimpleNamespace(min_keycode=8, max_keycode=255), socket=None
        )
        self.queue: list[Any] = []
        self.registered: list[int] = []
        self.synced = 0

    def screen(self) -> SimpleNamespace:
        return SimpleNamespace(root=self.root)

    def has_extension(self, name: str) -> bool:
        return name in self.extensions

    def xinput_query_version(self) -> SimpleNamespace:
        return SimpleNamespace(major_version=self.version[0], minor_version=self.version[1])

    def query_extension(self, name: str) -> SimpleNamespace:
        return SimpleNamespace(major_opcode=XI_MAJOR)

    def ge_add_event_data(self, major: int, evtype: int, struct: object) -> None:
        self.registered.append(evtype)

    def sync(self) -> None:
        self.synced += 1

    def xinput_query_device(self, deviceid: int) -> SimpleNamespace:
        assert deviceid == xinput.AllDevices
        return SimpleNamespace(
            devices=[
                SimpleNamespace(
                    deviceid=2, use=xinput.MasterPointer, name="Virtual core pointer", enabled=True
                ),
                SimpleNamespace(
                    deviceid=4,
                    use=xinput.SlavePointer,
                    name="Virtual core XTEST pointer",
                    enabled=True,
                ),
                SimpleNamespace(deviceid=8, use=99, name="odd", enabled=False),
            ]
        )

    def fileno(self) -> int:
        return 7

    def pending_events(self) -> int:
        return len(self.queue)

    def next_event(self) -> Any:
        return self.queue.pop(0)


def generic(
    evtype: int, source: int = 0, *, ext: int = XI_MAJOR, code: int = ge.GenericEventCode
) -> Any:
    return SimpleNamespace(type=code, extension=ext, evtype=evtype, data={"sourceid": source})


def make(display: FakeDisplay) -> XConnection:
    return XConnection(display, 1.0)


def test_select_requires_the_extension() -> None:
    with pytest.raises(XConnectionError, match="no XInput"):
        make(FakeDisplay(extensions=set())).select_input_events()


def test_select_requires_version_two() -> None:
    conn = make(FakeDisplay(extensions={"XInputExtension"}, version=(1, 5)))
    with pytest.raises(XConnectionError, match="XInput 2"):
        conn.select_input_events()


def test_select_masks_and_registration() -> None:
    display = FakeDisplay(extensions={"XInputExtension"})
    make(display).select_input_events()
    [[(deviceid, mask)]] = display.root.selected
    assert deviceid == xinput.AllDevices
    assert mask == (
        xinput.RawKeyPressMask
        | xinput.RawButtonPressMask
        | xinput.RawMotionMask
        | xinput.HierarchyChangedMask
    )
    assert display.registered == [xinput.RawKeyPress, xinput.RawButtonPress, xinput.RawMotion]


def test_drain_requires_select() -> None:
    with pytest.raises(XConnectionError, match="select_input_events"):
        make(FakeDisplay(extensions=set())).drain_input_events()


def test_drain_keeps_only_kind_and_source() -> None:
    display = FakeDisplay(extensions={"XInputExtension"})
    conn = make(display)
    conn.select_input_events()
    display.queue = [
        generic(xinput.RawKeyPress, 5),
        generic(xinput.RawButtonPress, 4),
        generic(xinput.RawMotion, 4),
        generic(xinput.HierarchyChanged),
        generic(xinput.RawKeyRelease, 5),  # not selected, ignored
        generic(xinput.RawMotion, 9, ext=XI_MAJOR + 1),  # another extension
        generic(xinput.RawMotion, 9, code=2),  # not a generic event
    ]
    events = conn.drain_input_events()
    assert [(e.kind, e.source_id) for e in events] == [
        (InputEventKind.KEY, 5),
        (InputEventKind.BUTTON, 4),
        (InputEventKind.MOTION, 4),
        (InputEventKind.HIERARCHY, 0),
    ]
    assert conn.drain_input_events() == ()


def test_devices_and_fd() -> None:
    conn = make(FakeDisplay(extensions=set()))
    devices = conn.input_devices()
    assert [(d.device_id, d.use, d.enabled) for d in devices] == [
        (2, "master_pointer", True),
        (4, "slave_pointer", True),
        (8, "unknown", False),
    ]
    assert devices[1].name == "Virtual core XTEST pointer"
    assert conn.input_fd() == 7
