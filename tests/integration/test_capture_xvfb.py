"""Capture on the isolated Xvfb: masking and click mapping at three scales on both monitors."""

import queue
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image
from Xlib import X
from Xlib import display as xdisplay

from glasshand.input.pointer import Pointer
from glasshand.security.policy import WindowInfo
from glasshand.x11.capture import Screenshots
from glasshand.x11.connection import Geometry, XConnection
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowSnapshot, WindowTracker

pytestmark = pytest.mark.integration

CLICKLOG = Path(__file__).resolve().parents[1] / "apps" / "clicklog.py"
EVENT_TIMEOUT_S = 5.0
TOLERANCE = 1
RED = (255, 0, 0)
GREEN = (0, 255, 0)
BLUE = (0, 0, 255)


class _NullJournal:
    def down_button(self, button: int) -> None: ...

    def up_button(self, button: int) -> None: ...


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def _paint(disp: xdisplay.Display, x: int, y: int, colour: tuple[int, int, int]) -> object:
    root = disp.screen().root
    pixel = (colour[0] << 16) | (colour[1] << 8) | colour[2]
    win = root.create_window(
        x, y, 300, 200, 0, disp.screen().root_depth, X.InputOutput, X.CopyFromParent,
        background_pixel=pixel, override_redirect=True,
    )  # fmt: skip
    win.map()
    disp.sync()
    return win


@pytest.fixture
def painted(x_display: str) -> Iterator[None]:
    """Solid windows: red on m1, green on m2 (allowed), blue on m1 (not allowed)."""
    disp = xdisplay.Display(f"unix{x_display}")
    wins = [
        _paint(disp, 100, 100, RED),
        _paint(disp, 600, 1600, GREEN),
        _paint(disp, 1000, 300, BLUE),
    ]
    time.sleep(0.3)
    try:
        yield
    finally:
        for win in wins:
            win.destroy()  # type: ignore[attr-defined]
        disp.sync()
        disp.close()


def _shots(conn: XConnection, denied_rects: list[tuple[int, int]]) -> Screenshots:
    """Screenshots that treat windows at the given positions as not allowed.

    The painted windows are override-redirect (no WM client list), so the fake window list
    describes them by geometry.
    """
    layout = MonitorLayout.read(conn)
    info = WindowInfo("t", "T", None, None, None)
    windows = tuple(
        WindowSnapshot(f"w{i}", i, info, geometry, layout.monitor_of_rect(geometry), False)
        for i, geometry in enumerate(
            (Geometry(x, y, 300, 200) for x, y in [(100, 100), (600, 1600), (1000, 300)]), start=1
        )
    )
    denied = {w.id for w in windows if (w.geometry.x, w.geometry.y) in denied_rects}
    return Screenshots(
        conn,
        lambda: layout,
        lambda _layout: windows,
        lambda _layout: None,
        lambda w: w.id not in denied,
    )


def _pixel(png: bytes, scale: float, x: int, y: int) -> tuple[int, int, int]:
    img = Image.open(BytesIO(png)).convert("RGB")
    return img.getpixel((round(x * scale), round(y * scale)))  # type: ignore[return-value]


def test_denied_window_is_black_and_others_keep_their_colour(
    conn: XConnection, painted: None
) -> None:
    shots = _shots(conn, [(1000, 300)])
    m1 = shots.capture(monitor="m1", max_side=1568)
    assert _pixel(m1.png, m1.meta.scale, 250, 200) == RED
    assert _pixel(m1.png, m1.meta.scale, 1150, 400) == (0, 0, 0)
    m2 = shots.capture(monitor="m2", max_side=1568)
    assert _pixel(m2.png, m2.meta.scale, 600 - 315 + 150, 1600 - 1440 + 100) == GREEN


def test_denied_window_on_m2_is_black(conn: XConnection, painted: None) -> None:
    shots = _shots(conn, [(600, 1600)])
    m2 = shots.capture(monitor="m2", max_side=1568)
    assert _pixel(m2.png, m2.meta.scale, 600 - 315 + 150, 1600 - 1440 + 100) == (0, 0, 0)


class _ClickLog:
    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self._lines: queue.Queue[str] = queue.Queue()
        assert proc.stdout is not None
        threading.Thread(target=self._pump, args=(proc.stdout,), daemon=True).start()
        assert self.next_line() == "ready"

    def _pump(self, stream: object) -> None:
        for line in stream:  # type: ignore[attr-defined]
            self._lines.put(line.strip())

    def next_line(self) -> str:
        return self._lines.get(timeout=EVENT_TIMEOUT_S)

    def event(self) -> tuple[str, int, int, int]:
        kind, button, x, y = self.next_line().split()
        return kind, int(button), int(x), int(y)


@pytest.fixture
def log(x_display: str) -> Iterator[_ClickLog]:
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, display from the guarded fixture
        [sys.executable, str(CLICKLOG), x_display],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        yield _ClickLog(proc)
    finally:
        proc.terminate()
        proc.wait(timeout=EVENT_TIMEOUT_S)
        assert proc.stdout is not None
        proc.stdout.close()


@pytest.mark.parametrize("max_side", [512, 1024, 1568])
@pytest.mark.parametrize("monitor", ["m1", "m2"])
def test_click_in_screenshot_space_lands_on_the_mapped_point(
    conn: XConnection, log: _ClickLog, monitor: str, max_side: int
) -> None:
    layout = MonitorLayout.read(conn)
    shots = Screenshots(conn, lambda: layout, lambda _l: (), lambda _l: None, lambda _w: True)
    meta = shots.capture(monitor=monitor, max_side=max_side).meta
    pointer = Pointer(conn, _NullJournal(), lambda: layout)
    for sx, sy in [(1, 1), (meta.width // 2, meta.height // 2), (meta.width - 2, meta.height - 2)]:
        rx, ry = shots.to_root(meta.id, sx, sy)
        mon = layout.by_id(monitor)
        assert mon is not None
        assert abs(rx - (mon.x + sx / meta.scale)) <= TOLERANCE
        assert abs(ry - (mon.y + sy / meta.scale)) <= TOLERANCE
        pointer.click(rx, ry)
        press, release = log.event(), log.event()
        assert press[:2] == ("press", 1)
        assert release[:2] == ("release", 1)
        for event in (press, release):
            assert abs(event[2] - rx) <= TOLERANCE
            assert abs(event[3] - ry) <= TOLERANCE
    assert not conn.query_pointer().buttons_down


WINDOW_TITLE = "glasshand-distinctive-title"
MANAGED_WAIT_S = 5.0


@pytest.fixture
def managed(x_display: str) -> Iterator[int]:
    """A normal (managed) white window with a distinctive title; the WM frames it."""
    disp = xdisplay.Display(f"unix{x_display}")
    root = disp.screen().root
    win = root.create_window(
        200, 200, 300, 200, 0, disp.screen().root_depth, X.InputOutput, X.CopyFromParent,
        background_pixel=disp.screen().white_pixel,
    )  # fmt: skip
    win.set_wm_name(WINDOW_TITLE)
    win.set_wm_class("secret", "Secret")
    win.map()
    disp.sync()
    try:
        yield int(win.id)
    finally:
        win.destroy()
        disp.sync()
        disp.close()


def test_denied_managed_window_is_black_over_its_whole_frame(
    conn: XConnection, managed: int
) -> None:
    layout = MonitorLayout.read(conn)
    tracker = WindowTracker(conn)
    deadline = time.monotonic() + MANAGED_WAIT_S
    snap = None
    while snap is None and time.monotonic() < deadline:
        snap = next((w for w in tracker.list_windows(layout) if w.xid == managed), None)
        if snap is None or snap.outer == snap.geometry:  # not framed yet
            snap = None
            time.sleep(0.05)
    assert snap is not None, "openbox never framed the window"
    frame = snap.outer
    assert frame.y < snap.geometry.y  # the title bar sits above the client origin
    shots = Screenshots(
        conn, lambda: layout, tracker.list_windows, lambda _l: None, lambda w: w.xid != managed
    )
    shot = shots.capture(monitor="m1", max_side=1568)
    scale = shot.meta.scale
    title_y = (frame.y + snap.geometry.y) // 2  # between the frame top and the client
    for x, y in [
        (snap.geometry.x + 150, title_y),
        (frame.x + 2, snap.geometry.y + 100),
        (frame.x + frame.width - 3, snap.geometry.y + 100),
        (snap.geometry.x + 150, frame.y + frame.height - 3),
        (snap.geometry.x + 150, snap.geometry.y + 100),
    ]:
        assert _pixel(shot.png, scale, x, y) == (0, 0, 0), (x, y)
