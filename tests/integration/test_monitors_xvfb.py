"""Monitor layout against the isolated Xvfb display (skipped without GLASSHAND_TEST_DISPLAY)."""

import subprocess
import time
from collections.abc import Iterator

import pytest

from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import OFF_SCREEN, MonitorLayout, MonitorWatcher

pytestmark = pytest.mark.integration

EXTRA = "EXTRA-1"
WATCH_BUDGET_S = 0.2


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def test_layout_from_server_is_the_users(conn: XConnection) -> None:
    layout = MonitorLayout.read(conn)
    assert [(m.id, m.name, m.primary, m.x, m.y, m.width, m.height) for m in layout.monitors] == [
        ("m1", "DP-0", True, 0, 0, 2560, 1440),
        ("m2", "DP-3", False, 315, 1440, 1920, 1080),
    ]
    assert (layout.root_width, layout.root_height) == (2560, 2520)
    assert layout.classify(100, 2000) == OFF_SCREEN
    assert layout.classify(400, 2000) == "m2"


def test_watcher_sees_layout_change_within_200ms(x_display: str, conn: XConnection) -> None:
    # --setmonitor sends no RandR event on Xvfb, so this exercises the periodic re-read.
    watcher = MonitorWatcher(conn, refresh_s=0.05)
    assert len(watcher.layout.monitors) == 2
    try:
        # Only the display named by x_display is ever passed to xrandr.
        subprocess.run(  # noqa: S603 - fixed argv, display from the guarded fixture
            ["xrandr", "--display", x_display, "--setmonitor", EXTRA, "100/30x100/30+0+0", "none"],  # noqa: S607 - xrandr from PATH, as in CI
            check=True,
            capture_output=True,
        )
        deadline = time.monotonic() + WATCH_BUDGET_S
        while not watcher.poll():
            assert time.monotonic() < deadline, "layout change not seen within 200 ms"
            time.sleep(0.005)
        assert EXTRA in {m.name for m in watcher.layout.monitors}
    finally:
        subprocess.run(  # noqa: S603 - fixed argv, display from the guarded fixture
            ["xrandr", "--display", x_display, "--delmonitor", EXTRA],  # noqa: S607 - xrandr from PATH, as in CI
            check=False,
            capture_output=True,
        )
