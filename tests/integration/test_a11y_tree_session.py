"""Tree reads of the GTK test apps on the isolated CI display and session bus.

Skipped without GLASSHAND_TEST_DISPLAY and the isolated session (see conftest): it only ever
talks to the AT-SPI bus of the ``dbus-run-session`` that ``scripts/ci-integration.sh`` creates.
"""

import asyncio
import os
import signal
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from tests.integration.gtk_apps import GtkApp

from glasshand.a11y.bus import A11yBus
from glasshand.a11y.tree import DEFAULT_MAX_NODES, A11yNode, A11yTree, read_tree
from glasshand.security.policy import is_sensitive_label
from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowSnapshot, WindowTracker

pytestmark = pytest.mark.integration

WAIT_S = 15.0
VIEW_TIMEOUT_S = 5.0
LIST_ITEMS = 150
ACCESSIBLE = "org.a11y.atspi.Accessible"
COMPONENT = "org.a11y.atspi.Component"
PROPERTIES = "org.freedesktop.DBus.Properties"


class SpyBus(A11yBus):
    """The real client, recording every call (member and target path) before sending it."""

    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, str]] = []

    async def call(  # noqa: PLR0913, PLR0917
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        self.seen.append((member, path))
        return await super().call(dest, path, iface, member, signature, body)


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def snapshot_of(conn: XConnection, app: GtkApp) -> WindowSnapshot:
    tracker = WindowTracker(conn)
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        for window in tracker.list_windows(MonitorLayout.read(conn)):
            if window.xid == app.window:
                return window
        time.sleep(0.1)
    pytest.fail("the window manager never listed the test app's window")


def walk(node: A11yNode) -> Iterator[A11yNode]:
    yield node
    for child in node.children:
        yield from walk(child)


async def diagnose(bus: SpyBus, window: WindowSnapshot) -> str:
    """Read-only description of what the bus shows for the window's process (for failures)."""
    lines: list[str] = []
    try:
        apps = await bus.applications()
        lines.append(f"applications: {apps}")
        for app in apps:
            body = await bus.call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetConnectionUnixProcessID",
                "s",
                [app.bus_name],
            )
            if not body or body[0] != window.info.xres_pid:
                continue
            kids = await bus.call(app.bus_name, app.path, ACCESSIBLE, "GetChildren")
            for dest, path in kids[0]:
                role = (await bus.call(dest, path, ACCESSIBLE, "GetRole"))[0]
                name = await bus.call(dest, path, PROPERTIES, "Get", "ss", [ACCESSIBLE, "Name"])
                rect = await bus.call(dest, path, COMPONENT, "GetExtents", "u", [0])
                lines.append(f"  child {path}: role={role!r} name={name[0]!r} extents={rect}")
    except Exception as exc:
        lines.append(f"diagnosis failed: {exc!r}")
    return "\n".join(lines)


async def read_until(
    bus: SpyBus, window: WindowSnapshot, ready: Callable[[A11yTree], bool]
) -> A11yTree:
    """Apps register a moment after mapping; read until the tree looks complete."""
    deadline = time.monotonic() + WAIT_S
    last: A11yTree | None = None
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            last = await read_tree(bus, window, view_timeout_s=VIEW_TIMEOUT_S)
        except Exception as exc:  # not registered yet
            last, last_error = None, exc
        if last is not None and last.root is not None and ready(last):
            return last
        await asyncio.sleep(0.25)
    pytest.fail(
        "the app's tree never became readable\n"
        f"window: geometry={window.geometry} frame={window.frame} gtk={window.gtk_extents}\n"
        f"last error: {last_error!r}\nlast tree: {last}\n{await diagnose(bus, window)}"
    )


def has_name_entry(tree: A11yTree) -> bool:
    return tree.root is not None and any(n.name == "Name" for n in walk(tree.root))


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_keylog_apps_are_read_fully(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, script: str
) -> None:
    app = gtk_app_factory(script)
    window = snapshot_of(conn, app)

    async def scenario() -> tuple[A11yTree, SpyBus]:
        bus = SpyBus()
        state = await bus.connect()
        assert state.available
        try:
            return await read_until(bus, window, has_name_entry), bus
        finally:
            await bus.close()

    tree, bus = asyncio.run(asyncio.wait_for(scenario(), 60))
    assert tree.root is not None
    assert not tree.partial
    assert tree.node_count < DEFAULT_MAX_NODES
    nodes = list(walk(tree.root))
    by_name = {n.name: n for n in nodes if n.name}
    assert "Name" in by_name and "Text" in by_name["Name"].interfaces
    dump = "\n".join(
        f"  {n.role!r} {n.name!r} states={sorted(n.states)} kids={n.child_count}" for n in nodes
    )
    # Every password-like node (by role, state or label: GTK4 may expose its PasswordEntry as a
    # plain text box named "Password") must be found and left unread.
    secrets = [
        n
        for n in nodes
        if n.role == "password text" or "password" in n.states or is_sensitive_label(n.name)
    ]
    assert secrets, f"no password node in the tree:\n{dump}"
    assert all(n.value is None for n in secrets)
    # A GTK button holds a label with the same name; the button is the one that matters.
    buttons = [n for n in nodes if n.name == "Save" and n.role == "push button"]
    assert len(buttons) == 1, f"expected one Save button:\n{dump}"
    assert "sensitive" not in buttons[0].states
    assert any(n.child_count >= LIST_ITEMS for n in nodes)
    # No text read was ever sent to the password entry.
    text_targets = {path for member, path in bus.seen if member == "GetText"}
    assert not {n.ref[1] for n in secrets} & text_targets


def test_blocked_app_gives_a_partial_result_in_time(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection
) -> None:
    app = gtk_app_factory("slow_app.py", "--block-ms", "10000")
    window = snapshot_of(conn, app)

    async def scenario() -> tuple[A11yTree, float]:
        bus = SpyBus()
        await bus.connect()
        try:
            await read_until(bus, window, has_name_entry)
            os.kill(app.pid, signal.SIGUSR1)
            await asyncio.sleep(0.3)
            started = time.monotonic()
            tree = await read_tree(bus, window, view_timeout_s=VIEW_TIMEOUT_S)
            return tree, time.monotonic() - started
        finally:
            await bus.close()

    tree, elapsed = asyncio.run(asyncio.wait_for(scenario(), 60))
    assert tree.partial
    assert elapsed <= VIEW_TIMEOUT_S + 0.5
