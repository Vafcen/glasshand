"""O5 (runtime tripwire) and O6 (no AT-SPI bus) against a real bridge in the isolated CI session.

Gated like every integration test: ``x_display`` skips unless ``scripts/ci-integration.sh`` set the
isolated display, and the bus is the ``dbus-run-session`` one it created, never a real session.

O5 is driven by the *test*, not the bridge: the test connection sets ``ScreenReaderEnabled`` on
``org.a11y.Status`` and puts the value back afterwards. That ``Set`` is the single thing the O2
guard is told to let through (``tests.a11y_guard.FLIP_ALLOWANCE``, keyed by this test connection's
unique bus name); the bridge itself never sets anything.
"""

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import pytest
from dbus_fast import BusType, Message, MessageFlag, MessageType, Variant
from dbus_fast.aio import MessageBus
from tests.a11y_guard import FLIP_ALLOWANCE
from tests.e2e import running_bridge
from tests.mcp_stdio import McpProcess

pytestmark = pytest.mark.integration

STATUS_DEADLINE_S = 10.0
PROPERTIES = "org.freedesktop.DBus.Properties"


def status_of(server: McpProcess) -> str:
    return McpProcess.text(server.call_tool("status", {}))


def wait_for_status(server: McpProcess, wanted: str) -> str:
    deadline = time.monotonic() + STATUS_DEADLINE_S
    text = status_of(server)
    while wanted not in text:
        assert time.monotonic() < deadline, f"status never said {wanted!r}: {text}"
        time.sleep(0.1)
        text = status_of(server)
    return text


def property_call(member: str, *body: Any) -> Message:
    return Message(
        destination="org.a11y.Bus",
        path="/org/a11y/bus",
        interface=PROPERTIES,
        member=member,
        signature="ss" if member == "Get" else "ssv",
        body=list(body),
        flags=MessageFlag.NO_AUTOSTART,
    )


def flip_screen_reader(value: bool) -> bool:
    """The test's own ``Set`` of ``ScreenReaderEnabled``; returns the value it replaced."""

    async def main() -> bool:
        conn = await MessageBus(bus_type=BusType.SESSION).connect()
        try:
            assert conn.unique_name is not None
            reply = await conn.call(property_call("Get", "org.a11y.Status", "ScreenReaderEnabled"))
            assert reply.message_type is MessageType.METHOD_RETURN, reply.error_name
            previous: Any = reply.body[0].value
            assert isinstance(previous, bool)
            FLIP_ALLOWANCE.begin(conn.unique_name)  # the one Set the O2 guard must let through
            reply = await conn.call(
                property_call("Set", "org.a11y.Status", "ScreenReaderEnabled", Variant("b", value))
            )
            assert reply.message_type is MessageType.METHOD_RETURN, reply.error_name
            return previous
        finally:
            conn.disconnect()

    return asyncio.run(asyncio.wait_for(main(), 30))


def test_o5_screen_reader_turned_on_by_someone_else_stops_a11y(
    x_display: str, tmp_path: Path
) -> None:
    with running_bridge(tmp_path, x_display) as bridge:
        assert "a11y: on" in status_of(bridge.server), bridge.log()
        original = flip_screen_reader(True)
        try:
            assert original is False, "the isolated session starts with the screen reader off"
            text = wait_for_status(bridge.server, "a11y: off (screen reader on)")
            assert "a11y: on" not in text
            audit = (tmp_path / "state" / "glasshand" / "audit.jsonl").read_text()
            trips = [e for e in map(json.loads, audit.splitlines()) if e.get("event") == "tripwire"]
            assert len(trips) == 1
            assert trips[0]["level"] == "security"
        finally:
            flip_screen_reader(original)  # put it back: O3 compares the settings after the suite
            FLIP_ALLOWANCE.end()
        # The bridge never reverts anything and never un-trips: still off after the restore.
        time.sleep(1.0)
        assert "a11y: off (screen reader on)" in status_of(bridge.server)
        bridge.server.close_stdin()
        assert bridge.server.wait(20.0) == 0, bridge.log()


def test_o6_without_an_atspi_bus_the_bridge_starts_with_a11y_unavailable(
    x_display: str, tmp_path: Path
) -> None:
    dead = f"unix:path={tmp_path / 'no-such-bus'}"
    with running_bridge(tmp_path, x_display, {"DBUS_SESSION_BUS_ADDRESS": dead}) as bridge:
        status = status_of(bridge.server)
        assert status.startswith("glasshand "), bridge.log()
        assert "a11y: unavailable" in status
        assert "stopped: no" in status
        bridge.server.close_stdin()
        assert bridge.server.wait(20.0) == 0, bridge.log()
    assert not (tmp_path / "no-such-bus").exists()  # nothing was started or created there
