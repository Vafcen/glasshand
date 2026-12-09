"""The AT-SPI bus client against a fake message bus (never a real D-Bus connection)."""

import ast
import asyncio
import functools
from collections.abc import Callable, Coroutine
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from dbus_fast import BusType, Message, MessageFlag, MessageType, Variant

from glasshand.a11y import bus as bus_module
from glasshand.a11y.bus import (
    UNAVAILABLE,
    A11yBus,
    A11yState,
    AppRef,
    BusConnection,
    connect_dbus,
)
from glasshand.errors import ErrorCode, GlasshandError


def sync[**P](test: Callable[P, Coroutine[Any, Any, None]]) -> Callable[P, None]:
    """Run an async test body to completion (the project has no async pytest plugin)."""

    @functools.wraps(test)
    def run(*args: P.args, **kwargs: P.kwargs) -> None:
        asyncio.run(test(*args, **kwargs))

    return run


ADDRESS = "unix:path=/run/user/1000/at-spi/bus_0"


def ok(signature: str, *body: Any) -> Message:
    return Message(
        message_type=MessageType.METHOD_RETURN, signature=signature, body=list(body), reply_serial=1
    )


def err(name: str) -> Message:
    return Message(message_type=MessageType.ERROR, error_name=name, reply_serial=1)


def boolean(value: bool) -> Message:
    return ok("v", Variant("b", value))


def text(value: str) -> Message:
    return ok("v", Variant("s", value))


Handler = Callable[[Message], Message | None]


class FakeBus:
    """Answers every call from ``handler``; ``None`` from the handler means never answer."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.sent: list[Message] = []
        self.disconnected = 0
        self.raises: Exception | None = None
        self.handlers: list[Callable[[Message], Any]] = []
        self.gone = asyncio.Event()
        self.gone_error: Exception | None = None

    async def wait_for_disconnect(self) -> None:
        await self.gone.wait()
        if self.gone_error is not None:
            raise self.gone_error

    def drop(self, error: Exception | None = None) -> None:
        """The peer hung up (or the connection broke with ``error``)."""
        self.gone_error = error
        self.gone.set()

    def add_message_handler(self, handler: Callable[[Message], Any]) -> None:
        self.handlers.append(handler)

    def emit(self, msg: Message) -> None:
        for handler in list(self.handlers):
            handler(msg)

    async def call(self, msg: Message) -> Message:
        self.sent.append(msg)
        if self.raises is not None:
            raise self.raises
        reply = self.handler(msg)
        if reply is None:
            await asyncio.sleep(3600)
        assert reply is not None
        return reply

    def disconnect(self) -> None:
        self.disconnected += 1


class Connector:
    """Hands out one fake per bus: ``session`` for ``None``, ``atspi`` for the address."""

    def __init__(self, session: FakeBus | None, atspi: FakeBus | None) -> None:
        self.session = session
        self.atspi = atspi
        self.requested: list[str | None] = []

    async def __call__(self, address: str | None) -> BusConnection:
        self.requested.append(address)
        target = self.session if address is None else self.atspi
        if target is None:
            raise OSError("no such bus")
        return target


def session_handler(
    address: Message | None = None, enabled: Message | None = None, reader: Message | None = None
) -> Handler:
    def handle(msg: Message) -> Message | None:
        if msg.member == "AddMatch":
            return ok("")
        if msg.member == "GetAddress":
            return address if address is not None else ok("s", ADDRESS)
        assert msg.member == "Get"
        prop = msg.body[1]
        return (enabled or boolean(True)) if prop == "IsEnabled" else (reader or boolean(False))

    return handle


async def connected(atspi_handler: Handler, **kwargs: Any) -> tuple[A11yBus, FakeBus]:
    atspi = FakeBus(atspi_handler)
    bus = A11yBus(0.05, Connector(FakeBus(session_handler()), atspi), **kwargs)
    state = await bus.connect()
    assert state.available
    return bus, atspi


# -- connect ---------------------------------------------------------------------------


@sync
async def test_connect_reads_state_and_joins_the_atspi_bus() -> None:
    session = FakeBus(session_handler())
    atspi = FakeBus(lambda _m: ok(""))
    connector = Connector(session, atspi)
    bus = A11yBus(0.05, connector)
    state = await bus.connect()
    assert state == A11yState(enabled=True, screen_reader=False, available=True)
    assert bus.available
    assert connector.requested == [None, ADDRESS]
    assert session.disconnected == 0  # kept open for the tripwire subscription
    members = [(m.interface, m.member) for m in session.sent]
    assert members == [
        ("org.freedesktop.DBus", "AddMatch"),
        ("org.a11y.Bus", "GetAddress"),
        ("org.freedesktop.DBus.Properties", "Get"),
        ("org.freedesktop.DBus.Properties", "Get"),
    ]
    assert [m.body for m in session.sent[2:]] == [
        ["org.a11y.Status", "IsEnabled"],
        ["org.a11y.Status", "ScreenReaderEnabled"],
    ]
    assert all(m.flags & MessageFlag.NO_AUTOSTART for m in session.sent)


@sync
async def test_connect_reports_unreadable_properties_as_none() -> None:
    handler = session_handler(enabled=err("x.Fail"), reader=ok("s", "not a variant"))
    bus = A11yBus(0.05, Connector(FakeBus(handler), FakeBus(lambda _m: ok(""))))
    state = await bus.connect()
    assert state == A11yState(enabled=None, screen_reader=None, available=True)


@sync
async def test_property_reply_that_is_not_a_bool_is_none() -> None:
    handler = session_handler(enabled=ok("v", Variant("s", "yes")), reader=ok(""))
    bus = A11yBus(0.05, Connector(FakeBus(handler), FakeBus(lambda _m: ok(""))))
    assert (await bus.connect()).enabled is None


@pytest.mark.parametrize(
    "reply",
    [err("org.freedesktop.DBus.Error.ServiceUnknown"), ok(""), ok("i", 3), ok("s", "")],
)
@sync
async def test_missing_or_odd_address_means_unavailable(reply: Message) -> None:
    session = FakeBus(session_handler(address=reply))
    connector = Connector(session, FakeBus(lambda _m: ok("")))
    bus = A11yBus(0.05, connector)
    assert await bus.connect() == UNAVAILABLE
    assert not bus.available
    assert connector.requested == [None]
    assert session.disconnected == 1
    with pytest.raises(GlasshandError) as info:
        await bus.call("a", "/", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


@sync
async def test_no_session_bus_is_unavailable_not_fatal() -> None:
    bus = A11yBus(0.05, Connector(None, None))
    assert await bus.connect() == UNAVAILABLE


@sync
async def test_atspi_bus_that_cannot_be_joined_is_unavailable() -> None:
    session = FakeBus(session_handler())
    bus = A11yBus(0.05, Connector(session, None))
    assert await bus.connect() == UNAVAILABLE
    assert not bus.available
    assert session.disconnected == 1


@sync
async def test_silent_session_bus_times_out_into_unavailable() -> None:
    bus = A11yBus(0.05, Connector(FakeBus(lambda _m: None), None))
    assert await bus.connect() == UNAVAILABLE


@sync
async def test_reconnect_closes_the_previous_connection() -> None:
    atspi = FakeBus(lambda _m: ok(""))
    bus = A11yBus(0.05, Connector(FakeBus(session_handler()), atspi))
    await bus.connect()
    await bus.connect()
    assert atspi.disconnected == 1


# -- call ------------------------------------------------------------------------------


@sync
async def test_call_sends_a_no_autostart_message_and_returns_the_body() -> None:
    bus, atspi = await connected(lambda _m: ok("i", 7))
    assert await bus.call(":1.9", "/x", "org.a11y.atspi.Accessible", "GetRole", "s", ["a"]) == [7]
    sent = atspi.sent[0]
    assert (sent.destination, sent.path, sent.interface, sent.member) == (
        ":1.9",
        "/x",
        "org.a11y.atspi.Accessible",
        "GetRole",
    )
    assert sent.signature == "s"
    assert sent.body == ["a"]
    assert sent.flags & MessageFlag.NO_AUTOSTART


@sync
async def test_call_without_a_body_sends_an_empty_one() -> None:
    bus, atspi = await connected(lambda _m: ok(""))
    assert await bus.call(":1.9", "/x", "a.B", "Ping") == []
    assert atspi.sent[0].body == []


@sync
async def test_call_times_out_with_the_timeout_code() -> None:
    bus, _ = await connected(lambda _m: None)
    loop = asyncio.get_running_loop()
    start = loop.time()
    with pytest.raises(GlasshandError) as info:
        await bus.call(":1.9", "/x", "a.B", "Slow")
    assert info.value.code is ErrorCode.TIMEOUT
    assert loop.time() - start < 0.5


@pytest.mark.parametrize(
    ("error", "code"),
    [
        ("org.freedesktop.DBus.Error.ServiceUnknown", ErrorCode.STALE_ID),
        ("org.freedesktop.DBus.Error.NameHasNoOwner", ErrorCode.STALE_ID),
        ("org.freedesktop.DBus.Error.UnknownObject", ErrorCode.STALE_ID),
        ("org.freedesktop.DBus.Error.NoReply", ErrorCode.TIMEOUT),
        ("org.freedesktop.DBus.Error.AccessDenied", ErrorCode.A11Y_UNAVAILABLE),
    ],
)
@sync
async def test_error_replies_map_to_codes(error: str, code: ErrorCode) -> None:
    bus, _ = await connected(lambda _m: err(error))
    with pytest.raises(GlasshandError) as info:
        await bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is code


@sync
async def test_error_reply_without_a_name_is_unavailable() -> None:
    reply = Message(message_type=MessageType.ERROR, error_name="x.E", reply_serial=1)
    reply.error_name = None  # a peer that sends no name
    bus, _ = await connected(lambda _m: reply)
    with pytest.raises(GlasshandError) as info:
        await bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


@sync
async def test_lost_connection_is_unavailable() -> None:
    bus, atspi = await connected(lambda _m: ok(""))
    atspi.raises = ConnectionResetError("gone")
    with pytest.raises(GlasshandError) as info:
        await bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


@pytest.mark.parametrize("member", ["Set", "SetCaretOffset", "SetExtents"])
@sync
async def test_set_members_are_refused_and_never_sent(member: str) -> None:
    bus, atspi = await connected(lambda _m: ok(""))
    with pytest.raises(GlasshandError) as info:
        await bus.call(
            "org.a11y.Bus", "/org/a11y/bus", "org.freedesktop.DBus.Properties", member, "ssv"
        )
    assert info.value.code is ErrorCode.INVALID_ARGS
    assert atspi.sent == []


@sync
async def test_set_is_refused_even_without_a_bus() -> None:
    with pytest.raises(GlasshandError) as info:
        await A11yBus(0.05, Connector(None, None)).call("a", "/", "a.B", "Set")
    assert info.value.code is ErrorCode.INVALID_ARGS


@sync
async def test_close_is_idempotent() -> None:
    bus, atspi = await connected(lambda _m: ok(""))
    await bus.close()
    await bus.close()
    assert not bus.available
    assert atspi.disconnected == 1


# -- applications ----------------------------------------------------------------------

APPS: dict[str, tuple[str | None, int | None]] = {
    ":1.10": ("gedit", 100),
    ":1.11": ("gnome-shell", 101),
    ":1.12": ("shell-ish", 102),
}
EXES: dict[int, str | None] = {
    100: "/usr/bin/gedit",
    101: "/usr/bin/gnome-shell",
    102: "/usr/bin/gnome-shell",
    103: None,
}


def registry_handler(
    children: list[Any], apps: dict[str, tuple[str | None, int | None]]
) -> Handler:
    def handle(msg: Message) -> Message | None:
        if msg.member == "GetChildren":
            return ok("a(so)", children)
        if msg.member == "GetConnectionUnixProcessID":
            pid = apps[msg.body[0]][1]
            return err("org.freedesktop.DBus.Error.NameHasNoOwner") if pid is None else ok("u", pid)
        assert msg.member == "Get"
        assert msg.destination is not None
        name = apps[msg.destination][0]
        return err("x.Slow") if name is None else text(name)

    return handle


def lookup(pid: int | None) -> str | None:
    return None if pid is None else EXES.get(pid)


@sync
async def test_applications_skip_gnome_shell_by_name_and_by_process() -> None:
    children = [[name, "/org/a11y/atspi/accessible/root"] for name in APPS]
    bus, atspi = await connected(registry_handler(children, APPS), exe_lookup=lookup)
    refs = await bus.applications()
    assert refs == [AppRef(":1.10", "/org/a11y/atspi/accessible/root")]
    first = atspi.sent[0]
    assert (first.destination, first.path, first.interface, first.member) == (
        "org.a11y.atspi.Registry",
        "/org/a11y/atspi/accessible/root",
        "org.a11y.atspi.Accessible",
        "GetChildren",
    )
    assert all(m.flags & MessageFlag.NO_AUTOSTART for m in atspi.sent)


@sync
async def test_shell_is_dropped_when_only_one_signal_says_so() -> None:
    apps: dict[str, tuple[str | None, int | None]] = {
        ":1.1": ("gnome-shell", 100),  # name says shell, exe does not
        ":1.2": ("GNOME-Shell", None),  # name only (case-insensitive), pid unknown
        ":1.3": ("renamed", 101),  # exe says shell, name does not
    }
    children = [[name, "/p"] for name in apps]
    bus, _ = await connected(registry_handler(children, apps), exe_lookup=lookup)
    assert await bus.applications() == []


@sync
async def test_unknown_identity_fails_closed_but_one_clean_signal_keeps_the_app() -> None:
    apps: dict[str, tuple[str | None, int | None]] = {
        ":1.1": (None, 103),  # nothing readable: dropped
        ":1.2": (None, 100),  # frozen app, exe is clean: kept
        ":1.3": ("gedit", None),  # name is clean, pid unknown: kept
        ":1.4": ("gedit", 103),  # exe unreadable but name clean: kept
    }
    children = [[name, "/p"] for name in apps]
    bus, _ = await connected(registry_handler(children, apps), exe_lookup=lookup)
    assert [ref.bus_name for ref in await bus.applications()] == [":1.2", ":1.3", ":1.4"]


@sync
async def test_non_string_name_value_counts_as_unknown() -> None:
    def handle(msg: Message) -> Message | None:
        if msg.member == "GetChildren":
            return ok("a(so)", [[":1.1", "/p"]])
        if msg.member == "GetConnectionUnixProcessID":
            return ok("s", "not a pid")
        return ok("v", Variant("i", 3))

    bus, _ = await connected(handle, exe_lookup=lookup)
    assert await bus.applications() == []


@sync
async def test_name_reply_without_a_body_counts_as_unknown() -> None:
    def handle(msg: Message) -> Message | None:
        if msg.member == "GetChildren":
            return ok("a(so)", [[":1.1", "/p"]])
        if msg.member == "GetConnectionUnixProcessID":
            return err("x.E")
        return ok("")

    bus, _ = await connected(handle, exe_lookup=lookup)
    assert await bus.applications() == []


@sync
async def test_default_exe_lookup_reads_proc() -> None:
    children = [[":1.1", "/p"]]
    handler = registry_handler(children, {":1.1": ("self", __import__("os").getpid())})
    bus, _ = await connected(handler)
    assert [ref.bus_name for ref in await bus.applications()] == [":1.1"]


@pytest.mark.parametrize(
    "body", [[], ["not a list"], [[["only-name"], [1, "/p"], [":1.1", 2], "str"]]]
)
@sync
async def test_malformed_children_are_ignored(body: list[Any]) -> None:
    def handle(_m: Message) -> Message | None:
        # Bypass body validation: a hostile peer need not respect the signature.
        return cast(Message, SimpleNamespace(message_type=MessageType.METHOD_RETURN, body=body))

    bus, _ = await connected(handle)
    assert await bus.applications() == []


@sync
async def test_applications_propagates_registry_errors() -> None:
    bus, _ = await connected(lambda _m: err("org.freedesktop.DBus.Error.ServiceUnknown"))
    with pytest.raises(GlasshandError) as info:
        await bus.applications()
    assert info.value.code is ErrorCode.STALE_ID


@sync
async def test_applications_without_a_bus_is_unavailable() -> None:
    with pytest.raises(GlasshandError) as info:
        await A11yBus(0.05, Connector(None, None)).applications()
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


# -- O5/O6: the runtime tripwire --------------------------------------------------------


def changed(value: Variant | None, invalidated: tuple[str, ...] = ()) -> Message:
    props = {} if value is None else {"ScreenReaderEnabled": value}
    return Message(
        message_type=MessageType.SIGNAL,
        path="/org/a11y/bus",
        interface="org.freedesktop.DBus.Properties",
        member="PropertiesChanged",
        signature="sa{sv}as",
        body=["org.a11y.Status", props, list(invalidated)],
    )


class Ticker:
    """An injectable sleep: each ``tick`` lets one pending 5 s wait finish."""

    def __init__(self) -> None:
        self.waits: list[float] = []
        self._queue: asyncio.Queue[None] = asyncio.Queue()

    async def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        await self._queue.get()

    async def tick(self) -> None:
        self._queue.put_nowait(None)
        await settle()


async def settle() -> None:
    for _ in range(10):
        await asyncio.sleep(0)


class Rig:
    def __init__(self, reader: Message | None = None) -> None:
        self.session = FakeBus(session_handler(reader=reader))
        self.atspi = FakeBus(lambda _m: ok(""))
        self.trips = 0
        self.ticker = Ticker()
        self.bus = A11yBus(
            0.05,
            Connector(self.session, self.atspi),
            on_trip=self.tripped,
            recheck_interval_s=5.0,
            sleep=self.ticker.sleep,
        )

    def tripped(self) -> None:
        self.trips += 1


async def rig_connected() -> Rig:
    rig = Rig()
    assert (await rig.bus.connect()).available
    return rig


@sync
async def test_connect_subscribes_before_reading_the_status() -> None:
    rig = await rig_connected()
    sent = [(m.member, m.body) for m in rig.session.sent]
    assert sent[0][0] == "AddMatch"
    (rule,) = sent[0][1]
    assert "member='PropertiesChanged'" in rule
    assert "arg0='org.a11y.Status'" in rule
    assert len(rig.session.handlers) == 1
    assert rig.bus.status_text() == "a11y: on"
    assert not rig.bus.screen_reader_on


@sync
async def test_signal_turning_the_screen_reader_on_trips() -> None:
    rig = await rig_connected()
    rig.session.emit(changed(Variant("b", True)))
    assert rig.bus.screen_reader_on
    assert not rig.bus.available
    assert rig.trips == 1
    assert rig.bus.status_text() == "a11y: off (screen reader on)"
    assert rig.atspi.disconnected == 1
    assert rig.session.disconnected == 1


@sync
async def test_no_traffic_after_the_trip_and_nothing_is_ever_set() -> None:
    rig = await rig_connected()
    rig.session.emit(changed(Variant("b", True)))
    sent_before = (len(rig.session.sent), len(rig.atspi.sent))
    for call in (
        rig.bus.call(":1.9", "/x", "a.B", "M"),
        rig.bus.applications(),
    ):
        with pytest.raises(GlasshandError) as info:
            await call
        assert info.value.code is ErrorCode.A11Y_UNAVAILABLE
    assert (len(rig.session.sent), len(rig.atspi.sent)) == sent_before
    every = [*rig.session.sent, *rig.atspi.sent]
    assert not [m for m in every if str(m.member).startswith("Set")]


@sync
async def test_trip_is_a_latch_and_fires_once() -> None:
    rig = await rig_connected()
    rig.session.emit(changed(Variant("b", True)))
    rig.session.emit(changed(Variant("b", False)))  # turned off again: still latched
    rig.session.emit(changed(Variant("b", True)))
    assert rig.bus.screen_reader_on
    assert rig.trips == 1
    sent_before = len(rig.session.sent)
    state = await rig.bus.connect()  # a reconnect does not clear it nor touch the bus
    assert state == A11yState(enabled=None, screen_reader=True, available=False)
    assert len(rig.session.sent) == sent_before


@sync
async def test_invalidated_value_fails_closed() -> None:
    rig = await rig_connected()
    rig.session.emit(changed(None, ("ScreenReaderEnabled",)))
    assert rig.bus.screen_reader_on
    assert rig.trips == 1


@pytest.mark.parametrize(
    "msg",
    [
        changed(Variant("b", False)),
        changed(None),
        changed(Variant("s", "true")),
        changed(None, ("IsEnabled",)),
        Message(
            message_type=MessageType.SIGNAL,
            path="/org/a11y/bus",
            interface="org.freedesktop.DBus.Properties",
            member="Other",
        ),
        Message(
            message_type=MessageType.SIGNAL,
            path="/other",
            interface="org.freedesktop.DBus.Properties",
            member="PropertiesChanged",
            signature="sa{sv}as",
            body=["org.a11y.Status", {"ScreenReaderEnabled": Variant("b", True)}, []],
        ),
        Message(
            message_type=MessageType.SIGNAL,
            path="/org/a11y/bus",
            interface="org.freedesktop.DBus.Properties",
            member="PropertiesChanged",
            signature="sa{sv}as",
            body=["org.other.Status", {"ScreenReaderEnabled": Variant("b", True)}, []],
        ),
        Message(
            message_type=MessageType.SIGNAL,
            path="/org/a11y/bus",
            interface="org.freedesktop.DBus.Properties",
            member="PropertiesChanged",
        ),
        Message(
            message_type=MessageType.METHOD_CALL, path="/org/a11y/bus", member="PropertiesChanged"
        ),
    ],
)
@sync
async def test_other_signals_do_not_trip(msg: Message) -> None:
    rig = await rig_connected()
    rig.session.emit(msg)
    assert not rig.bus.screen_reader_on
    assert rig.bus.available
    assert rig.trips == 0


@sync
async def test_already_on_at_startup_never_joins_the_atspi_bus() -> None:
    rig = Rig(reader=boolean(True))
    state = await rig.bus.connect()
    assert state == A11yState(enabled=True, screen_reader=True, available=False)
    assert rig.bus.screen_reader_on
    assert rig.trips == 1
    assert rig.bus.status_text() == "a11y: off (screen reader on)"
    assert rig.atspi.sent == []
    assert rig.session.disconnected == 1
    with pytest.raises(GlasshandError) as info:
        await rig.bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


@sync
async def test_signal_while_the_atspi_bus_connects_wins() -> None:
    session = FakeBus(session_handler())
    atspi = FakeBus(lambda _m: ok(""))

    async def connector(address: str | None) -> BusConnection:
        if address is None:
            return session
        session.emit(changed(Variant("b", True)))  # arrives while connecting
        return atspi

    bus = A11yBus(0.05, connector)
    state = await bus.connect()
    assert state == A11yState(enabled=True, screen_reader=True, available=False)
    assert not bus.available
    assert atspi.disconnected == 1
    assert atspi.sent == []


@sync
async def test_a_failing_trip_callback_does_not_undo_the_trip() -> None:
    def boom() -> None:
        raise OSError("disk full")

    session = FakeBus(session_handler())
    bus = A11yBus(0.05, Connector(session, FakeBus(lambda _m: ok(""))), on_trip=boom)
    await bus.connect()
    session.emit(changed(Variant("b", True)))
    assert bus.screen_reader_on


@sync
async def test_trip_without_a_callback() -> None:
    session = FakeBus(session_handler())
    bus = A11yBus(0.05, Connector(session, FakeBus(lambda _m: ok(""))))
    await bus.connect()
    session.emit(changed(Variant("b", True)))
    assert bus.status_text() == "a11y: off (screen reader on)"


@sync
async def test_refused_subscription_leaves_a11y_unavailable() -> None:
    def handler(msg: Message) -> Message | None:
        return err("org.freedesktop.DBus.Error.AccessDenied") if msg.member == "AddMatch" else None

    session = FakeBus(handler)
    bus = A11yBus(0.05, Connector(session, FakeBus(lambda _m: ok(""))))
    assert await bus.connect() == UNAVAILABLE
    assert session.disconnected == 1  # a blind tripwire means no AT-SPI at all


@sync
async def test_close_drops_the_session_connection_too() -> None:
    rig = await rig_connected()
    await rig.bus.close()
    assert rig.session.disconnected == 1
    assert rig.bus.status_text() == "a11y: unavailable"


@sync
async def test_o6_missing_bus_is_unavailable_and_nothing_is_started() -> None:
    bus = A11yBus(0.05, Connector(None, None))
    assert await bus.connect() == UNAVAILABLE
    assert bus.status_text() == "a11y: unavailable"
    with pytest.raises(GlasshandError) as info:
        await bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE


@sync
async def test_o6_launcher_missing_on_the_session_bus_starts_nothing() -> None:
    def handler(msg: Message) -> Message | None:
        if msg.member == "AddMatch":
            return ok("")
        return err("org.freedesktop.DBus.Error.ServiceUnknown")

    session = FakeBus(handler)
    bus = A11yBus(0.05, Connector(session, None))
    assert await bus.connect() == UNAVAILABLE
    assert all(m.flags & MessageFlag.NO_AUTOSTART for m in session.sent)


# -- the tripwire must not go blind silently ----------------------------------------------


async def assert_refused_without_sending(rig: Rig) -> None:
    sent = (len(rig.session.sent), len(rig.atspi.sent))
    with pytest.raises(GlasshandError) as info:
        await rig.bus.call(":1.9", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.A11Y_UNAVAILABLE
    assert (len(rig.session.sent), len(rig.atspi.sent)) == sent


def assert_lost(rig: Rig) -> None:
    assert rig.bus.tripwire_lost
    assert not rig.bus.screen_reader_on
    assert not rig.bus.available
    assert rig.bus.status_text() == "a11y: off (tripwire lost)"
    assert rig.trips == 1
    assert rig.atspi.disconnected == 1
    assert rig.session.disconnected == 1


@pytest.mark.parametrize("error", [None, ConnectionResetError("reset")])
@sync
async def test_session_connection_loss_latches_tripwire_lost(error: Exception | None) -> None:
    rig = await rig_connected()
    await settle()
    rig.session.drop(error)
    await settle()
    assert_lost(rig)
    await assert_refused_without_sending(rig)
    assert await rig.bus.connect() == UNAVAILABLE  # the latch survives a reconnect


@sync
async def test_recheck_reads_every_interval_with_get_only() -> None:
    rig = await rig_connected()
    await settle()
    assert rig.ticker.waits == [5.0]
    before = len(rig.session.sent)
    await rig.ticker.tick()
    await rig.ticker.tick()
    assert rig.ticker.waits == [5.0, 5.0, 5.0]
    new = rig.session.sent[before:]
    assert [(m.interface, m.member, m.body) for m in new] == [
        ("org.freedesktop.DBus.Properties", "Get", ["org.a11y.Status", "ScreenReaderEnabled"])
    ] * 2
    assert all(m.flags & MessageFlag.NO_AUTOSTART for m in rig.session.sent)
    assert rig.bus.available


@sync
async def test_recheck_finding_the_screen_reader_on_trips_like_the_signal() -> None:
    rig = Rig()
    flag = {"on": False}
    base = rig.session.handler

    def handler(msg: Message) -> Message | None:
        if msg.member == "Get" and msg.body[1] == "ScreenReaderEnabled" and flag["on"]:
            return boolean(True)
        return base(msg)

    rig.session.handler = handler
    await rig.bus.connect()
    await settle()
    await rig.ticker.tick()
    assert rig.bus.available
    flag["on"] = True
    await rig.ticker.tick()
    assert rig.bus.screen_reader_on
    assert rig.bus.status_text() == "a11y: off (screen reader on)"
    assert rig.trips == 1
    await assert_refused_without_sending(rig)
    await rig.ticker.tick()  # the monitor is gone: no further reads
    assert rig.ticker.waits == [5.0, 5.0]


@pytest.mark.parametrize("failure", ["error-reply", "not-a-bool", "exception", "timeout"])
@sync
async def test_failed_recheck_latches_tripwire_lost(failure: str) -> None:
    rig = Rig()
    flag = {"fail": False}
    base = rig.session.handler

    def handler(msg: Message) -> Message | None:
        if msg.member == "Get" and msg.body[1] == "ScreenReaderEnabled" and flag["fail"]:
            if failure == "exception":
                raise ConnectionResetError("gone")
            if failure == "timeout":
                return None
            return err("x.Fail") if failure == "error-reply" else ok("v", Variant("s", "?"))
        return base(msg)

    rig.session.handler = handler
    await rig.bus.connect()
    await settle()
    flag["fail"] = True
    await rig.ticker.tick()
    await asyncio.sleep(0.1)  # the timeout case waits out the 50 ms call budget
    assert_lost(rig)
    await assert_refused_without_sending(rig)


@sync
async def test_close_cancels_the_monitors_without_latching() -> None:
    rig = await rig_connected()
    await settle()
    await rig.bus.close()
    await settle()
    assert not rig.bus.tripwire_lost
    assert rig.trips == 0
    assert rig.bus.status_text() == "a11y: unavailable"


@sync
async def test_a_trip_from_the_signal_stops_the_monitors() -> None:
    rig = await rig_connected()
    await settle()
    rig.session.emit(changed(Variant("b", True)))
    await settle()
    rig.session.drop()  # our own disconnect must never turn into "tripwire lost"
    await settle()
    assert rig.bus.screen_reader_on
    assert not rig.bus.tripwire_lost
    assert rig.trips == 1


@sync
async def test_session_dropped_during_the_atspi_connect_is_caught_by_the_watcher() -> None:
    session = FakeBus(session_handler())

    async def connector(address: str | None) -> BusConnection:
        if address is None:
            return session
        session.drop()  # the session connection dies while the AT-SPI bus connects
        await settle()
        return FakeBus(lambda _m: ok(""))

    bus = A11yBus(0.05, connector)
    assert (await bus.connect()).available  # the watcher notices on its first turn
    await settle()
    assert bus.tripwire_lost
    assert not bus.available


# -- default connector -----------------------------------------------------------------


@sync
async def test_default_connector_picks_session_or_address(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[dict[str, Any]] = []

    class FakeMessageBus:
        def __init__(self, **kwargs: Any) -> None:
            created.append(kwargs)

        async def connect(self) -> "FakeMessageBus":
            return self

    monkeypatch.setattr(bus_module, "MessageBus", FakeMessageBus)
    await connect_dbus(None)
    await connect_dbus(ADDRESS)
    assert created == [{"bus_type": BusType.SESSION}, {"bus_address": ADDRESS}]


# -- O2 (static): this module can never write ------------------------------------------

SOURCE = Path(bus_module.__file__)
STATUS_PROPERTIES = {"IsEnabled", "ScreenReaderEnabled"}


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def _is_set_name(value: object) -> bool:
    return isinstance(value, str) and value.startswith("Set")


def test_source_has_no_property_setter() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    parents = _parents(tree)
    for node in ast.walk(tree):
        # No identifier that sets anything: no ``Set`` member, no ``set_*`` function.
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            assert not node.name.lower().startswith("set"), node.name
        if isinstance(node, ast.Attribute):
            assert not node.attr.lower().startswith("set"), node.attr
        if isinstance(node, ast.Constant) and _is_set_name(node.value):
            # The only string that starts with "Set" is the guard prefix itself.
            target = parents[node]
            assert isinstance(target, ast.AnnAssign | ast.Assign), ast.dump(parents[node])
            names = [
                t.id
                for t in (target.targets if isinstance(target, ast.Assign) else [target.target])
                if isinstance(t, ast.Name)
            ]
            assert names == ["_WRITE_PREFIX"]


def test_every_message_member_is_a_read() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    reads = {"GetAddress", "Get", "GetChildren", "GetConnectionUnixProcessID", "AddMatch"}
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "Message"
    ]
    assert len(calls) == 1  # only ``_read_only_call`` builds messages
    for call in [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "_read_only_call"
    ]:
        member = call.args[3] if len(call.args) > 3 else None
        if isinstance(member, ast.Constant):
            assert member.value in reads
        else:  # the generic ``call`` passes its parameter, guarded at run time
            assert isinstance(member, ast.Name)
            assert member.id == "member"


def test_status_properties_only_appear_as_get_arguments() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    parents = _parents(tree)
    # The property names are only passed (as ``prop``) to the read helper; the helper builds a
    # ``Properties.Get`` with them and never any other member.
    seen = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value in STATUS_PROPERTIES:
            parent = parents[node]
            if isinstance(parent, ast.Assign):  # the module constants naming the properties
                assert [t.id for t in parent.targets if isinstance(t, ast.Name)] == [
                    "_SCREEN_READER"
                ]
                seen.add(node.value)
                continue
            assert isinstance(parent, ast.Call), ast.dump(parent)
            assert isinstance(parent.func, ast.Attribute)
            assert parent.func.attr == "_read_status"
            seen.add(node.value)
    assert seen == STATUS_PROPERTIES
    helper = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_read_status"
    )
    members = [
        a.value
        for call in ast.walk(helper)
        if isinstance(call, ast.Call)
        for a in call.args
        if isinstance(a, ast.Constant) and a.value in {"Get", "GetAll"}
    ]
    assert members == ["Get"]


@sync
async def test_malformed_call_is_invalid_args_and_never_sent() -> None:
    bus, atspi = await connected(lambda _m: ok(""))
    with pytest.raises(GlasshandError) as info:
        await bus.call("not a name", "/x", "a.B", "M")
    assert info.value.code is ErrorCode.INVALID_ARGS
    assert atspi.sent == []


@sync
async def test_a_known_shell_process_is_never_called() -> None:
    apps: dict[str, tuple[str | None, int | None]] = {":1.3": ("renamed", 101)}  # exe is shell
    seen: list[tuple[str, str]] = []
    handler = registry_handler([[":1.3", "/p"]], apps)

    def spy(msg: Message) -> Message | None:
        seen.append((str(msg.destination), str(msg.member)))
        return handler(msg)

    bus, _ = await connected(spy, exe_lookup=lookup)
    assert await bus.applications() == []
    assert (":1.3", "Get") not in seen
