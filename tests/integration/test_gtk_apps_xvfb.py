"""Smoke tests for the GTK test apps: each starts, reports ready and sits on the AT-SPI bus.

The bus check is read only: ``org.a11y.Bus.GetAddress`` on the isolated session bus, then
``GetChildren`` on the AT-SPI registry root of the address it returns. Nothing is set.
"""

import asyncio
import time
from collections.abc import Callable

import pytest
from dbus_fast import Message, MessageType
from dbus_fast.aio import MessageBus
from tests.integration.gtk_apps import GtkApp

pytestmark = pytest.mark.integration

APPS = [
    pytest.param(("keylog_gtk3.py",), id="keylog_gtk3"),
    pytest.param(("keylog_gtk4.py",), id="keylog_gtk4"),
    pytest.param(("slow_app.py", "--block-ms", "100"), id="slow_app"),
    pytest.param(("fake_prompt.py",), id="fake_prompt"),
]
REGISTRATION_TIMEOUT_S = 15.0
POLL_S = 0.25


async def _call(
    bus: MessageBus, destination: str, path: str, interface: str, member: str
) -> Message:
    reply = await bus.call(
        Message(destination=destination, path=path, interface=interface, member=member)
    )
    assert reply is not None
    assert reply.message_type == MessageType.METHOD_RETURN, reply.error_name
    return reply


async def _registered_pids() -> set[int]:
    """PIDs of the applications registered on the AT-SPI bus (read only)."""
    session = await MessageBus().connect()
    try:
        address = (
            await _call(session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus", "GetAddress")
        ).body[0]
    finally:
        session.disconnect()
    a11y = await MessageBus(bus_address=address).connect()
    try:
        children = (
            await _call(
                a11y,
                "org.a11y.atspi.Registry",
                "/org/a11y/atspi/accessible/root",
                "org.a11y.atspi.Accessible",
                "GetChildren",
            )
        ).body[0]
        pids: set[int] = set()
        for name, _path in children:
            reply = await a11y.call(
                Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member="GetConnectionUnixProcessID",
                    signature="s",
                    body=[name],
                )
            )
            if reply is not None and reply.message_type == MessageType.METHOD_RETURN:
                pids.add(int(reply.body[0]))
        return pids
    finally:
        a11y.disconnect()


@pytest.mark.parametrize("command", APPS)
def test_app_reports_ready(
    gtk_app_factory: Callable[..., GtkApp], command: tuple[str, ...]
) -> None:
    app = gtk_app_factory(*command)
    assert app.window > 0
    assert app.pid == app.process.pid
    assert app.process.poll() is None


@pytest.mark.parametrize("command", APPS)
def test_app_is_on_the_atspi_bus(
    gtk_app_factory: Callable[..., GtkApp], command: tuple[str, ...]
) -> None:
    app = gtk_app_factory(*command)
    deadline = time.monotonic() + REGISTRATION_TIMEOUT_S
    while True:
        pids = asyncio.run(_registered_pids())
        if app.pid in pids:
            return
        if time.monotonic() > deadline:
            pytest.fail(f"pid {app.pid} never appeared on the AT-SPI bus (saw {sorted(pids)})")
        time.sleep(POLL_S)
