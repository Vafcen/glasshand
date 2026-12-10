"""Windows and screen lock against the isolated Xvfb + openbox + test bus.

Skipped without GLASSHAND_TEST_DISPLAY (see conftest). The D-Bus part only ever talks to the
session bus that ``scripts/ci-integration.sh`` creates with ``dbus-run-session``.
"""

import asyncio
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from dbus_fast import BusType, Message
from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, method
from Xlib import X, Xatom
from Xlib import display as xdisplay

from glasshand.x11 import windows
from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowSnapshot, WindowTracker, screen_locked

pytestmark = pytest.mark.integration

WAIT_S = 5.0


def wait_until(condition: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    pytest.fail(f"timed out waiting for {what}")


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def test_windows(x_display: str) -> Iterator[list[tuple[Any, int]]]:
    """Two mapped top-level windows owned by this process, with distinct WM_CLASS."""
    disp = xdisplay.Display(f"unix{x_display}")
    created: list[tuple[Any, int]] = []
    try:
        root = disp.screen().root
        for index, (instance, cls) in enumerate((("alpha", "Alpha"), ("beta", "Beta"))):
            win = root.create_window(
                100 + 400 * index, 120, 300, 200, 0, disp.screen().root_depth,
                X.InputOutput, X.CopyFromParent, background_pixel=disp.screen().white_pixel,
            )  # fmt: skip
            win.set_wm_class(instance, cls)
            win.set_wm_name(f"title {instance}")
            win.change_property(disp.get_atom("_NET_WM_PID"), Xatom.CARDINAL, 32, [os.getpid()])
            win.map()
            created.append((win, int(win.id)))
        disp.sync()
        yield created
    finally:
        for win, _ in created:
            win.destroy()
        disp.sync()
        disp.close()


def is_active(conn: XConnection, xid: int) -> bool:
    return conn.active_window() == xid


def listed(tracker: WindowTracker, conn: XConnection, xids: list[int]) -> dict[int, WindowSnapshot]:
    layout = MonitorLayout.read(conn)
    return {w.xid: w for w in tracker.list_windows(layout) if w.xid in xids}


def test_windows_listed_with_class_pid_exe_and_geometry(
    conn: XConnection, test_windows: list[tuple[Any, int]]
) -> None:
    xids = [xid for _, xid in test_windows]
    tracker = WindowTracker(conn)
    wait_until(lambda: len(listed(tracker, conn, xids)) == 2, "openbox to manage both windows")
    found = listed(tracker, conn, xids)
    alpha, beta = (found[xid] for xid in xids)
    assert (alpha.info.wm_instance, alpha.info.wm_class) == ("alpha", "Alpha")
    assert (beta.info.wm_instance, beta.info.wm_class) == ("beta", "Beta")
    assert alpha.id != beta.id
    exe = str(Path(sys.executable).resolve())
    for snap in (alpha, beta):
        assert snap.info.xres_pid == os.getpid()
        assert snap.info.net_wm_pid == os.getpid()
        assert snap.info.exe == exe
        assert (snap.geometry.width, snap.geometry.height) == (300, 200)
        assert snap.monitor == "m1"
    # The window manager chooses the placement (openbox ignores the requested position), so
    # compare with the client origin in root coordinates as the X server itself reports it.
    for window, xid in test_windows:
        origin = window.translate_coords(window.query_tree().root, 0, 0)
        assert (found[xid].geometry.x, found[xid].geometry.y) == (-origin.x, -origin.y)
    assert conn.window_title(alpha.xid) == "title alpha"


def test_activate_window_sets_net_active_window(
    conn: XConnection, test_windows: list[tuple[Any, int]]
) -> None:
    xids = [xid for _, xid in test_windows]
    tracker = WindowTracker(conn)
    wait_until(lambda: len(listed(tracker, conn, xids)) == 2, "openbox to manage both windows")
    layout = MonitorLayout.read(conn)
    by_xid = listed(tracker, conn, xids)
    for xid in xids:
        tracker.activate(by_xid[xid].id)
        wait_until(partial(is_active, conn, xid), f"window {xid} to be active")
        active = tracker.active_window(layout)
        assert active is not None
        assert active.xid == xid
        assert active.active


class ScreenSaver(ServiceInterface):
    def __init__(self) -> None:
        super().__init__("org.gnome.ScreenSaver")
        self.active = False

    @method()
    def GetActive(self) -> "b":  # type: ignore[name-defined]  # noqa: F821
        return self.active


def test_screen_locked_follows_the_fake_service() -> None:
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if not address:
        pytest.fail("no isolated session bus (DBUS_SESSION_BUS_ADDRESS is unset)")
    if address.startswith("unix:path=/run/user/"):
        pytest.fail("refusing to use what looks like the real session bus")
    windows._state["absent_logged"] = False

    async def activatable() -> bool:
        # A host with GNOME installed ships a service file that makes the daemon start the real
        # ScreenSaver on demand, so "absent" cannot be tested there.
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        try:
            reply = await bus.call(
                Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member="ListActivatableNames",
                )
            )
        finally:
            bus.disconnect()
        return "org.gnome.ScreenSaver" in reply.body[0]

    async def scenario() -> list[bool | None]:
        can_test_absent = not await activatable()
        # Before the service exists: absent, so unlocked.
        results: list[bool | None] = [await screen_locked() if can_test_absent else None]
        bus = await MessageBus(bus_type=BusType.SESSION).connect()
        service = ScreenSaver()
        bus.export("/org/gnome/ScreenSaver", service)
        await bus.request_name("org.gnome.ScreenSaver")
        service.active = True
        results.append(await screen_locked())
        service.active = False
        results.append(await screen_locked())
        bus.disconnect()
        if not can_test_absent:
            return [*results, None]
        # Stopped again: absent once the daemon has released the name.
        deadline = time.monotonic() + WAIT_S
        while time.monotonic() < deadline:
            locked = await screen_locked()
            if not locked:
                break
            await asyncio.sleep(0.05)
        return [*results, locked]

    first, locked, unlocked, last = asyncio.run(scenario())
    assert (locked, unlocked) == (True, False)
    assert first in (False, None)  # None: absent state not testable on this host
    assert last in (False, None)


def test_doctor_lists_every_window_with_its_class_and_exe(
    x_display: str, test_windows: list[tuple[Any, int]], tmp_path: Path
) -> None:
    (tmp_path / "glasshand").mkdir(mode=0o700)
    env = {**os.environ, "DISPLAY": x_display, "XDG_CONFIG_HOME": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-P", "-m", "glasshand", "doctor"],
        env=env, capture_output=True, text=True, timeout=30, check=False,
    )  # fmt: skip
    assert "FAIL config: config file not found" in result.stdout, result.stderr
    exe = Path(sys.executable).resolve()
    assert f'wm_class = "Alpha"  exe = "{exe}"  not allowed' in result.stdout
    assert "title alpha" not in result.stdout
    assert result.returncode == 1
