"""The AT-SPI bus client against the isolated CI session (at-spi-bus-launcher runs there).

Skipped without GLASSHAND_TEST_DISPLAY (see conftest): it only ever talks to the session bus
that ``scripts/ci-integration.sh`` creates with ``dbus-run-session``, never a real session.
"""

import asyncio
import time
from collections.abc import Coroutine
from typing import Any

import pytest
from dbus_fast import BusType, Message, MessageFlag, PropertyAccess
from dbus_fast.aio import MessageBus
from dbus_fast.constants import RequestNameReply
from dbus_fast.service import ServiceInterface, dbus_property, method

from glasshand.a11y.bus import A11yBus, A11yState
from glasshand.errors import ErrorCode, GlasshandError

pytestmark = pytest.mark.integration

ROOT = "/org/a11y/atspi/accessible/root"
ACCESSIBLE = "org.a11y.atspi.Accessible"
CALL_TIMEOUT_S = 1.5


class Root(ServiceInterface):
    """A minimal ``org.a11y.atspi.Accessible`` root: a name and a list of children."""

    def __init__(self, name: str, children: list[tuple[str, str]]) -> None:
        super().__init__(ACCESSIBLE)
        self._name = name
        self._children = children

    @dbus_property(access=PropertyAccess.READ)
    def Name(self) -> "s":  # type: ignore[name-defined]  # noqa: F821
        return self._name

    @method()
    def GetChildren(self) -> "a(so)":  # type: ignore[valid-type]  # noqa: F821
        return self._children


def run(coro: Coroutine[Any, Any, None]) -> None:
    asyncio.run(asyncio.wait_for(coro, 20))


def unique(conn: MessageBus) -> str:
    assert conn.unique_name is not None
    return conn.unique_name


async def connect_state() -> tuple[A11yBus, A11yState]:
    bus = A11yBus(CALL_TIMEOUT_S)
    return bus, await bus.connect()


def test_address_and_status_are_read() -> None:
    async def body() -> None:
        bus, state = await connect_state()
        try:
            assert state.available
            assert isinstance(state.enabled, bool)
            assert isinstance(state.screen_reader, bool)
        finally:
            await bus.close()

    run(body())


def test_registry_lists_apps_and_skips_gnome_shell() -> None:
    async def body() -> None:
        bus, state = await connect_state()
        assert state.available
        # Same address the client uses; the fakes live on the isolated AT-SPI bus.
        address = await _address()
        app = await MessageBus(bus_address=address).connect()
        shell = await MessageBus(bus_address=address).connect()
        registry = await MessageBus(bus_address=address).connect()
        try:
            app.export(ROOT, Root("fake-app", []))
            shell.export(ROOT, Root("gnome-shell", []))
            children = [(unique(app), ROOT), (unique(shell), ROOT)]
            registry.export(ROOT, Root("registry", children))
            reply = await registry.request_name("org.a11y.atspi.Registry")
            if reply is not RequestNameReply.PRIMARY_OWNER:
                pytest.skip("a real registry daemon is running; the fake cannot take its name")
            refs = await bus.applications()
            assert [ref.bus_name for ref in refs] == [unique(app)]
        finally:
            for conn in (app, shell, registry):
                conn.disconnect()
            await bus.close()

    run(body())


def test_a_service_that_never_answers_times_out_within_1_6_s() -> None:
    async def body() -> None:
        bus, state = await connect_state()
        assert state.available
        mute = await MessageBus(bus_address=await _address()).connect()
        mute.add_message_handler(lambda _msg: True)  # swallow every call, never reply
        try:
            start = time.monotonic()
            with pytest.raises(GlasshandError) as info:
                await bus.call(unique(mute), "/", ACCESSIBLE, "GetChildren")
            elapsed = time.monotonic() - start
            assert info.value.code is ErrorCode.TIMEOUT
            assert elapsed < 1.6
        finally:
            mute.disconnect()
            await bus.close()

    run(body())


def test_absent_peer_does_not_get_started() -> None:
    async def body() -> None:
        bus, state = await connect_state()
        assert state.available
        try:
            with pytest.raises(GlasshandError) as info:
                await bus.call("org.glasshand.NoSuchService", "/", ACCESSIBLE, "GetChildren")
            assert info.value.code is ErrorCode.STALE_ID
        finally:
            await bus.close()

    run(body())


async def _address() -> str:
    session = await MessageBus(bus_type=BusType.SESSION).connect()
    try:
        reply = await session.call(
            Message(
                destination="org.a11y.Bus",
                path="/org/a11y/bus",
                interface="org.a11y.Bus",
                member="GetAddress",
                flags=MessageFlag.NO_AUTOSTART,
            )
        )
    finally:
        session.disconnect()
    address: Any = reply.body[0]
    assert isinstance(address, str)
    return address
