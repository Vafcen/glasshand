"""Monitor layout and watcher, with the user's desktop layout and a fake X display."""

from types import SimpleNamespace
from typing import Any

import pytest
from Xlib.ext import randr

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry, MonitorInfo, XConnection, XConnectionError
from glasshand.x11.monitors import OFF_SCREEN, MonitorLayout, MonitorWatcher

FIRST_EVENT = 90

DP0 = MonitorInfo("DP-0", True, 0, 0, 2560, 1440)
DP3 = MonitorInfo("DP-3", False, 315, 1440, 1920, 1080)
ROOT = Geometry(0, 0, 2560, 2520)


def user_layout() -> MonitorLayout:
    return MonitorLayout.build((DP3, DP0), ROOT)


def test_ids_primary_first_then_by_position() -> None:
    layout = user_layout()
    assert [(m.id, m.name, m.primary) for m in layout.monitors] == [
        ("m1", "DP-0", True),
        ("m2", "DP-3", False),
    ]
    assert (layout.root_width, layout.root_height) == (2560, 2520)
    m2 = layout.by_id("m2")
    assert m2 is not None
    assert (m2.x, m2.y, m2.width, m2.height) == (315, 1440, 1920, 1080)
    assert layout.by_id("m3") is None


def test_primary_not_leftmost_still_m1() -> None:
    left = MonitorInfo("L", False, 0, 0, 100, 100)
    right = MonitorInfo("R", True, 100, 0, 100, 100)
    extra = MonitorInfo("X", False, 200, 0, 100, 100)
    layout = MonitorLayout.build((extra, right, left), Geometry(0, 0, 300, 100))
    assert [m.name for m in layout.monitors] == ["R", "L", "X"]


def test_without_primary_ordered_by_position_and_empty_monitors_dropped() -> None:
    b = MonitorInfo("B", False, 100, 0, 100, 100)
    a = MonitorInfo("A", False, 0, 0, 100, 100)
    empty = MonitorInfo("E", False, 0, 0, 0, 0)
    layout = MonitorLayout.build((b, empty, a), Geometry(0, 0, 200, 100))
    assert [(m.id, m.name, m.primary) for m in layout.monitors] == [
        ("m1", "A", False),
        ("m2", "B", False),
    ]


@pytest.mark.parametrize(
    ("x", "y", "expected"),
    [
        (0, 0, "m1"),
        (2559, 1439, "m1"),
        (314, 1439, "m1"),
        (314, 1440, OFF_SCREEN),  # dead zone, bottom-left strip
        (315, 1440, "m2"),
        (315, 1439, "m1"),
        (2234, 1440, "m2"),
        (2235, 1440, OFF_SCREEN),  # dead zone, bottom-right strip
        (2234, 2519, "m2"),
        (2234, 2520, OFF_SCREEN),  # below the root
        (0, 1440, OFF_SCREEN),  # bottom-left corner of the dead zone
        (0, 2519, OFF_SCREEN),
        (314, 2519, OFF_SCREEN),
        (2235, 2519, OFF_SCREEN),
        (2559, 1440, OFF_SCREEN),
        (2559, 2519, OFF_SCREEN),
        (2560, 0, OFF_SCREEN),  # beyond the root
        (-1, 0, OFF_SCREEN),
        (0, -1, OFF_SCREEN),
        (5000, 5000, OFF_SCREEN),
    ],
)
def test_classify(x: int, y: int, expected: str) -> None:
    assert user_layout().classify(x, y) == expected


def test_monitor_at_returns_monitor_or_raises_off_screen() -> None:
    layout = user_layout()
    assert layout.monitor_at(400, 1500).id == "m2"
    with pytest.raises(GlasshandError) as info:
        layout.monitor_at(100, 2000)
    assert info.value.code is ErrorCode.OFF_SCREEN


def test_monitor_at_ignores_monitor_outside_root() -> None:
    layout = MonitorLayout.build((DP0,), Geometry(0, 0, 100, 100))
    assert layout.classify(500, 500) == OFF_SCREEN


def test_monitor_of_rect_uses_centre() -> None:
    layout = user_layout()
    # Spans both monitors; centre (1000, 1500) is on m2.
    assert layout.monitor_of_rect(Geometry(500, 1000, 1000, 1000)) == "m2"
    # Spans both monitors; centre (1000, 1300) is on m1.
    assert layout.monitor_of_rect(Geometry(500, 1000, 1000, 600)) == "m1"
    # Centre exactly on the seam: y = 1440 belongs to m2.
    assert layout.monitor_of_rect(Geometry(500, 1340, 100, 200)) == "m2"
    # Centre in the dead zone.
    assert layout.monitor_of_rect(Geometry(0, 1500, 100, 100)) == OFF_SCREEN


# -- facade and watcher against a fake display -------------------------------------------


class FakeRoot:
    def __init__(self, display: "FakeDisplay") -> None:
        self.display = display

    def xrandr_get_monitors(self, is_active: bool) -> SimpleNamespace:
        assert is_active
        return SimpleNamespace(monitors=self.display.reply)

    def xrandr_select_input(self, mask: int) -> None:
        self.display.masks.append(mask)

    def get_geometry(self) -> SimpleNamespace:
        return SimpleNamespace(x=0, y=0, width=2560, height=2520)


class FakeDisplay:
    def __init__(self, *, randr_ext: bool = True, monitors_api: bool = True) -> None:
        self.display = SimpleNamespace(info=SimpleNamespace(min_keycode=8, max_keycode=255))
        self.randr_ext = randr_ext
        self.masks: list[int] = []
        self.queue: list[SimpleNamespace] = []
        self.reads = 0
        self.reply = [
            self._raw("DP-0", 1, (0, 0, 2560, 1440)),
            self._raw("DP-3", 0, (315, 1440, 1920, 1080)),
        ]
        self.root = FakeRoot(self)
        if not monitors_api:
            self.root = SimpleNamespace(get_geometry=self.root.get_geometry)  # type: ignore[assignment]

    @staticmethod
    def _raw(name: str, primary: int, rect: tuple[int, int, int, int]) -> SimpleNamespace:
        x, y, w, h = rect
        return SimpleNamespace(
            name=name, primary=primary, x=x, y=y, width_in_pixels=w, height_in_pixels=h
        )

    def screen(self) -> SimpleNamespace:
        return SimpleNamespace(root=self.root)

    def has_extension(self, name: str) -> bool:
        return self.randr_ext and name == "RANDR"

    def get_atom_name(self, atom: Any) -> str:
        self.reads += 1
        return str(atom)

    def sync(self) -> None:
        pass

    def query_extension(self, name: str) -> SimpleNamespace:
        assert name == "RANDR"
        return SimpleNamespace(first_event=FIRST_EVENT)

    def pending_events(self) -> int:
        return len(self.queue)

    def next_event(self) -> SimpleNamespace:
        return self.queue.pop(0)

    def close(self) -> None:
        pass


def connect(fake: FakeDisplay) -> XConnection:
    return XConnection(fake, 1.0)


def test_facade_monitors_maps_reply() -> None:
    conn = connect(FakeDisplay())
    assert conn.monitors() == (DP0, DP3)


def test_facade_requires_randr_monitors() -> None:
    for fake in (FakeDisplay(randr_ext=False), FakeDisplay(monitors_api=False)):
        conn = connect(fake)
        with pytest.raises(XConnectionError, match=r"RandR 1\.5"):
            conn.monitors()
        with pytest.raises(XConnectionError, match=r"RandR 1\.5"):
            conn.select_monitor_events()


def test_poll_requires_selection() -> None:
    with pytest.raises(XConnectionError, match="select_monitor_events"):
        connect(FakeDisplay()).poll_monitor_change()


def test_select_requests_screen_crtc_and_output_masks() -> None:
    fake = FakeDisplay()
    connect(fake).select_monitor_events()
    assert fake.masks == [
        randr.RRScreenChangeNotifyMask
        | randr.RRCrtcChangeNotifyMask
        | randr.RROutputChangeNotifyMask
    ]


def test_poll_only_reports_randr_events_and_drains_queue() -> None:
    fake = FakeDisplay()
    conn = connect(fake)
    conn.select_monitor_events()
    assert conn.poll_monitor_change() is False
    fake.queue = [SimpleNamespace(type=2)]  # unrelated event
    assert conn.poll_monitor_change() is False
    assert fake.queue == []
    fake.queue = [SimpleNamespace(type=FIRST_EVENT + randr.RRScreenChangeNotify)]
    assert conn.poll_monitor_change() is True
    fake.queue = [SimpleNamespace(type=FIRST_EVENT + randr.RRNotify), SimpleNamespace(type=2)]
    assert conn.poll_monitor_change() is True
    assert fake.queue == []


def test_watcher_refreshes_on_event_before_interval() -> None:
    fake = FakeDisplay()
    watcher = MonitorWatcher(connect(fake), refresh_s=1.0, clock=lambda: 0.0)
    assert [m.id for m in watcher.layout.monitors] == ["m1", "m2"]
    assert watcher.poll() is False

    fake.reply = [fake._raw("DP-0", 1, (0, 0, 2560, 1440))]
    assert watcher.poll() is False  # no event yet: layout unchanged
    assert len(watcher.layout.monitors) == 2

    fake.queue = [
        SimpleNamespace(type=FIRST_EVENT + randr.RRScreenChangeNotify),
        SimpleNamespace(type=FIRST_EVENT + randr.RRNotify),
    ]
    reads_before = fake.reads
    assert watcher.poll() is True
    assert fake.reads == reads_before + 1  # coalesced into one read
    assert [m.id for m in watcher.layout.monitors] == ["m1"]
    assert watcher.layout.classify(400, 1500) == OFF_SCREEN


def test_watcher_refreshes_periodically_without_events() -> None:
    fake = FakeDisplay()
    now = [0.0]
    watcher = MonitorWatcher(connect(fake), refresh_s=1.0, clock=lambda: now[0])
    fake.reply = [fake._raw("DP-0", 1, (0, 0, 2560, 1440))]
    now[0] = 0.5
    assert watcher.poll() is False  # interval not reached, no event
    now[0] = 1.0
    assert watcher.poll() is True  # periodic re-read sees the change
    assert [m.id for m in watcher.layout.monitors] == ["m1"]
    now[0] = 2.5
    reads = fake.reads
    assert watcher.poll() is False  # re-read, but nothing changed
    assert fake.reads == reads + 1


def test_watcher_rejects_non_positive_interval() -> None:
    with pytest.raises(ValueError, match="refresh_s"):
        MonitorWatcher(connect(FakeDisplay()), refresh_s=0)
