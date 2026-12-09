"""Read-only AT-SPI bus client over dbus-fast (DESIGN.md §6, §7; THREAT_MODEL.md §5.2).

The bridge only ever *reads* the accessibility state of the session. This module is the single
place that may name the ``org.a11y.Status`` properties, and it has no code path that writes
them: there is no property setter, and the generic ``A11yBus.call`` refuses every ``Set*``
member. Tests inspect this file's AST to keep it that way.

Nothing here starts anything: every message carries ``NO_AUTOSTART``, so an absent bus
launcher or an absent application stays absent. A missing AT-SPI bus simply yields
``available=False`` (O6) and ``A11Y_UNAVAILABLE`` for the a11y features.

Runtime tripwire (O5, THREAT_MODEL.md §5.2): ``connect`` keeps its session-bus connection and
subscribes (``AddMatch``, a read) to ``PropertiesChanged`` of ``org.a11y.Status`` *before* it
reads the status, so no change is missed. If ``ScreenReaderEnabled`` is, or becomes, true (or
its value is invalidated and so unknown), the client latches ``screen_reader_on``, drops both
connections and refuses every later ``call`` with ``A11Y_UNAVAILABLE`` without sending
anything. The latch never resets in this process and nothing is ever reverted. A signal that
trips it needs no trust in its sender: tripping only turns accessibility *off*.

Defence in depth: while a11y is on, the status is also re-read (``Properties.Get`` only) every
``RECHECK_INTERVAL_S`` seconds, and a true value trips exactly like the signal. The tripwire
must never go blind silently: if the session connection that carries the subscription drops, or
a re-read fails, the client latches *tripwire lost* the same way (``a11y: off (tripwire
lost)``), drops everything and refuses every later call without sending.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from dbus_fast import BusType, Message, MessageFlag, MessageType
from dbus_fast.aio import MessageBus

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.windows import exe_of

_LOG = logging.getLogger(__name__)

DEFAULT_CALL_TIMEOUT_S = 1.5
"""Per-call budget (DESIGN.md §6); the caller passes ``Limits.atspi_call_timeout_s``."""

_BUS_NAME = "org.a11y.Bus"
_BUS_PATH = "/org/a11y/bus"
_STATUS_INTERFACE = "org.a11y.Status"
_PROPERTIES_INTERFACE = "org.freedesktop.DBus.Properties"
_REGISTRY_NAME = "org.a11y.atspi.Registry"
_REGISTRY_ROOT = "/org/a11y/atspi/accessible/root"
_ACCESSIBLE_INTERFACE = "org.a11y.atspi.Accessible"
_DAEMON_NAME = "org.freedesktop.DBus"
_DAEMON_PATH = "/org/freedesktop/DBus"
_PROPERTIES_CHANGED = "PropertiesChanged"
_SCREEN_READER = "ScreenReaderEnabled"
_STATUS_MATCH = (
    f"type='signal',sender='{_BUS_NAME}',interface='{_PROPERTIES_INTERFACE}',"
    f"member='{_PROPERTIES_CHANGED}',path='{_BUS_PATH}',arg0='{_STATUS_INTERFACE}'"
)
"""Only this one signal is subscribed to."""

STATUS_ON = "a11y: on"
STATUS_UNAVAILABLE = "a11y: unavailable"
STATUS_SCREEN_READER = "a11y: off (screen reader on)"
STATUS_TRIPWIRE_LOST = "a11y: off (tripwire lost)"

RECHECK_INTERVAL_S = 5.0
"""How often the status is re-read while a11y is on (THREAT_MODEL.md §5.2)."""

_ON = "screen reader on"
_LOST = "tripwire lost"

_CHANGED_BODY_LEN = 3
"""``PropertiesChanged`` carries (interface, changed, invalidated)."""

_WRITE_PREFIX = "Set"
"""Members starting with this are refused by ``A11yBus.call`` (property and AT-SPI setters)."""

_SHELL_NAME = "gnome-shell"
"""Never walked: its a11y paths are part of the original crash surface (DESIGN.md §7.4)."""

_GONE_ERRORS = frozenset(
    {
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.NameHasNoOwner",
        "org.freedesktop.DBus.Error.UnknownObject",
    }
)


class BusConnection(Protocol):
    """The slice of ``dbus_fast.aio.MessageBus`` this module uses (a fake in unit tests)."""

    async def call(self, msg: Message) -> Message: ...

    def disconnect(self) -> None: ...

    def add_message_handler(self, handler: Callable[[Message], Any]) -> None: ...

    async def wait_for_disconnect(self) -> None: ...


Connector = Callable[[str | None], Awaitable[BusConnection]]
"""Opens a connection: to the session bus for ``None``, else to that bus address."""


async def connect_dbus(address: str | None) -> BusConnection:
    """Default connector: the session bus when ``address`` is ``None``, else ``address``."""
    if address is None:
        return await MessageBus(bus_type=BusType.SESSION).connect()
    return await MessageBus(bus_address=address).connect()


@dataclass(frozen=True, slots=True)
class A11yState:
    """What the session says about accessibility. ``None`` means the value was unreadable."""

    enabled: bool | None
    screen_reader: bool | None
    available: bool


UNAVAILABLE = A11yState(enabled=None, screen_reader=None, available=False)


@dataclass(frozen=True, slots=True)
class AppRef:
    """An application's root accessible: its bus name and object path."""

    bus_name: str
    path: str


def _read_only_call(  # noqa: PLR0913, PLR0917 - mirrors the D-Bus method-call tuple
    destination: str,
    path: str,
    interface: str,
    member: str,
    signature: str = "",
    body: list[Any] | None = None,
) -> Message:
    """Build a method call that never auto-starts anything."""
    return Message(
        destination=destination,
        path=path,
        interface=interface,
        member=member,
        signature=signature,
        body=[] if body is None else body,
        flags=MessageFlag.NO_AUTOSTART,
    )


def _as_bool(reply: Message) -> bool | None:
    """The boolean inside a ``Properties.Get`` reply, or ``None`` for anything else."""
    if reply.message_type is not MessageType.METHOD_RETURN or not reply.body:
        return None
    value = getattr(reply.body[0], "value", None)
    return value if isinstance(value, bool) else None


class A11yBus:
    """Async, read-only client for the AT-SPI bus.

    ``connect`` never raises for a missing bus; it returns ``available=False`` and every later
    ``call`` raises ``A11Y_UNAVAILABLE``.
    """

    def __init__(  # noqa: PLR0913 - injection points for tests, all but the first keyword-only
        self,
        call_timeout_s: float = DEFAULT_CALL_TIMEOUT_S,
        connector: Connector = connect_dbus,
        exe_lookup: Callable[[int | None], str | None] = exe_of,
        *,
        on_trip: Callable[[], None] | None = None,
        recheck_interval_s: float = RECHECK_INTERVAL_S,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._timeout = call_timeout_s
        self._connector = connector
        self._exe_lookup = exe_lookup
        self._on_trip = on_trip
        self._bus: BusConnection | None = None
        self._session: BusConnection | None = None
        self._recheck_interval_s = recheck_interval_s
        self._sleep = sleep
        self._latched: str | None = None
        self._monitors: list[asyncio.Task[None]] = []

    @property
    def available(self) -> bool:
        """Whether the AT-SPI bus is connected (never after the tripwire fired)."""
        return self._bus is not None

    @property
    def screen_reader_on(self) -> bool:
        """Latched: the screen reader was on at startup or came on while the bridge ran."""
        return self._latched == _ON

    @property
    def tripwire_lost(self) -> bool:
        """Latched: the tripwire went blind (connection dropped or a re-read failed)."""
        return self._latched == _LOST

    def status_text(self) -> str:
        """The ``a11y:`` part of the ``status`` tool."""
        if self._latched == _ON:
            return STATUS_SCREEN_READER
        if self._latched == _LOST:
            return STATUS_TRIPWIRE_LOST
        return STATUS_ON if self.available else STATUS_UNAVAILABLE

    async def connect(self) -> A11yState:
        """Subscribe to the status signal, read the status, then join the AT-SPI bus."""
        await self.close()
        if self._latched is not None:  # the latch outlives every reconnect
            return A11yState(
                enabled=None, screen_reader=self.screen_reader_on or None, available=False
            )
        try:
            return await self._connect()
        except Exception:  # an absent or broken bus is not fatal (O6)
            _LOG.warning("AT-SPI bus not reachable; accessibility features are off", exc_info=True)
            await self.close()
            return UNAVAILABLE

    async def _connect(self) -> A11yState:
        session = await self._connector(None)
        self._session = session  # from here on ``close`` releases it
        session.add_message_handler(self._on_message)
        reply = await self._send(
            session,
            _read_only_call(
                _DAEMON_NAME, _DAEMON_PATH, _DAEMON_NAME, "AddMatch", "s", [_STATUS_MATCH]
            ),
        )
        if reply.message_type is not MessageType.METHOD_RETURN:  # blind tripwire: stay off
            msg = f"AddMatch refused: {reply.error_name}"
            raise RuntimeError(msg)
        address = await self._bus_address(session)
        if address is None:
            await self.close()
            return UNAVAILABLE
        enabled = await self._read_status(session, "IsEnabled")
        screen_reader = await self._read_status(session, _SCREEN_READER)
        if screen_reader is True:  # already on at startup: AT-SPI is never used
            self._latch(_ON, "on at startup")
            return A11yState(enabled=enabled, screen_reader=True, available=False)
        self._bus = await self._connector(address)
        if self._latched is not None:  # a latch fired while the AT-SPI bus was connecting
            await self.close()
            return A11yState(
                enabled=enabled, screen_reader=self.screen_reader_on or None, available=False
            )
        self._monitors = [
            asyncio.create_task(self._watch_session(session)),
            asyncio.create_task(self._recheck(session)),
        ]
        return A11yState(enabled=enabled, screen_reader=screen_reader, available=True)

    def _on_message(self, msg: Message) -> None:
        """Message handler of the session connection: only the status signal matters."""
        if (
            msg.message_type is not MessageType.SIGNAL
            or msg.member != _PROPERTIES_CHANGED
            or msg.path != _BUS_PATH
            or len(msg.body) < _CHANGED_BODY_LEN
            or msg.body[0] != _STATUS_INTERFACE
        ):
            return
        changed, invalidated = msg.body[1], msg.body[2]
        if _SCREEN_READER in invalidated:  # value unknown: fail closed
            self._latch(_ON, "invalidated")
        elif isinstance(changed, dict) and _SCREEN_READER in changed:
            value = getattr(changed[_SCREEN_READER], "value", None)
            if value is True:
                self._latch(_ON, "turned on")

    async def _watch_session(self, session: BusConnection) -> None:
        """Fail closed when the connection carrying the subscription goes away."""
        try:
            await session.wait_for_disconnect()
        except Exception:  # a connection error is as blind as a clean hang-up
            _LOG.warning("session bus connection failed", exc_info=True)
        self._latch(_LOST, "session bus connection lost")

    async def _recheck(self, session: BusConnection) -> None:
        """Re-read ``ScreenReaderEnabled`` (``Properties.Get`` only) at a fixed interval."""
        while True:
            await self._sleep(self._recheck_interval_s)
            try:
                value = await self._read_status(session, _SCREEN_READER)
            except Exception:  # timeout or lost connection
                value = None
            if value is True:
                self._latch(_ON, "on (re-read)")
                return
            if value is None:  # unreadable: the tripwire cannot see any more
                self._latch(_LOST, "re-read failed")
                return

    def _latch(self, kind: str, why: str) -> None:
        """Latch, drop every connection (synchronously, so nothing more is sent), then notify."""
        if self._latched is not None:
            return
        self._latched = kind
        _LOG.warning("a11y tripwire (%s): %s; all AT-SPI traffic stopped", kind, why)
        current = asyncio.current_task()
        for task in self._monitors:
            if task is not current:
                task.cancel()
        self._monitors = []
        for conn in (self._bus, self._session):
            if conn is not None:
                conn.disconnect()
        self._bus = self._session = None
        if self._on_trip is not None:
            try:
                self._on_trip()
            except Exception:  # the tripwire has already done its job
                _LOG.exception("tripwire callback failed")

    async def _bus_address(self, session: BusConnection) -> str | None:
        reply = await self._send(
            session, _read_only_call(_BUS_NAME, _BUS_PATH, _BUS_NAME, "GetAddress")
        )
        if reply.message_type is not MessageType.METHOD_RETURN:
            _LOG.info("%s did not give an address: %s", _BUS_NAME, reply.error_name)
            return None
        if not reply.body or not isinstance(reply.body[0], str) or not reply.body[0]:
            return None
        address: str = reply.body[0]
        return address

    async def _read_status(self, session: BusConnection, prop: str) -> bool | None:
        reply = await self._send(
            session,
            _read_only_call(
                _BUS_NAME,
                _BUS_PATH,
                _PROPERTIES_INTERFACE,
                "Get",
                "ss",
                [_STATUS_INTERFACE, prop],
            ),
        )
        return _as_bool(reply)

    async def _send(self, bus: BusConnection, message: Message) -> Message:
        async with asyncio.timeout(self._timeout):
            return await bus.call(message)

    async def call(  # noqa: PLR0913, PLR0917 - mirrors the D-Bus method-call tuple
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        """One read-only method call on the AT-SPI bus; returns the reply body.

        ``A11Y_UNAVAILABLE`` when there is no bus, the call lost its connection or the callee
        failed; ``TIMEOUT`` after the per-call budget; ``STALE_ID`` when the peer or object is
        gone; ``INVALID_ARGS`` for a ``Set*`` member (this client never writes) or a malformed call.
        """
        if member.startswith(_WRITE_PREFIX):
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"{member} is a write; refused")
        if self._latched is not None:
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, f"AT-SPI is off ({self._latched})")
        bus = self._bus
        if bus is None:
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the AT-SPI bus is not available")
        try:
            message = _read_only_call(dest, path, iface, member, signature, body)
        except Exception as exc:  # dbus-fast rejects malformed names, paths and bodies
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"malformed {member} call") from exc
        try:
            reply = await self._send(bus, message)
        except TimeoutError:
            raise GlasshandError(ErrorCode.TIMEOUT, f"{member} timed out") from None
        except Exception as exc:  # connection lost mid-call or a malformed request
            _LOG.warning("AT-SPI call %s failed", member, exc_info=True)
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, f"{member} failed") from exc
        return self._unwrap(reply, member)

    @staticmethod
    def _unwrap(reply: Message, member: str) -> list[Any]:
        if reply.message_type is MessageType.METHOD_RETURN:
            body: list[Any] = reply.body
            return body
        name = reply.error_name or "unknown error"
        if name in _GONE_ERRORS:
            raise GlasshandError(ErrorCode.STALE_ID, f"{member}: the target is gone")
        if name == "org.freedesktop.DBus.Error.NoReply":
            raise GlasshandError(ErrorCode.TIMEOUT, f"{member} timed out")
        raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, f"{member} failed: {name}")

    async def applications(self) -> list[AppRef]:
        """The registry's application roots, without gnome-shell.

        An application is dropped when its process (``GetConnectionUnixProcessID`` then
        ``/proc/<pid>/exe``) or its accessible name says gnome-shell, and also when neither can
        be read (fail closed). A recognised gnome-shell process is never asked for its name. A
        frozen app whose process is known to be something else stays listed.
        """
        body = await self.call(_REGISTRY_NAME, _REGISTRY_ROOT, _ACCESSIBLE_INTERFACE, "GetChildren")
        refs = _parse_refs(body)
        verdicts = await asyncio.gather(*(self._is_shell(ref) for ref in refs))
        return [ref for ref, shell in zip(refs, verdicts, strict=True) if shell is False]

    async def _is_shell(self, ref: AppRef) -> bool | None:
        """``True`` for gnome-shell, ``False`` when proven otherwise, ``None`` when unknown.

        The process is asked first (a call to the bus daemon, not to the app), so a recognised
        gnome-shell is never sent a single call. Otherwise the app's accessible name is read
        too: either signal saying gnome-shell drops it (helpers may run under another exe).
        """
        by_pid = await self._pid_says_shell(ref)
        if by_pid:
            return True
        by_name = await self._name_says_shell(ref)
        if by_name:
            return True
        if by_pid is None and by_name is None:
            return None
        return False

    async def _name_says_shell(self, ref: AppRef) -> bool | None:
        try:
            body = await self.call(
                ref.bus_name,
                ref.path,
                _PROPERTIES_INTERFACE,
                "Get",
                "ss",
                [_ACCESSIBLE_INTERFACE, "Name"],
            )
        except GlasshandError:
            return None
        value = getattr(body[0], "value", None) if body else None
        if not isinstance(value, str):
            return None
        return value.casefold() == _SHELL_NAME

    async def _pid_says_shell(self, ref: AppRef) -> bool | None:
        try:
            body = await self.call(
                _DAEMON_NAME,
                _DAEMON_PATH,
                _DAEMON_NAME,
                "GetConnectionUnixProcessID",
                "s",
                [ref.bus_name],
            )
        except GlasshandError:
            return None
        pid = body[0] if body and isinstance(body[0], int) else None
        exe = self._exe_lookup(pid)
        return None if exe is None else exe.endswith(_SHELL_NAME)

    async def close(self) -> None:
        """Drop the connections (not the latch). Safe to call twice."""
        monitors, self._monitors = self._monitors, []
        for task in monitors:
            task.cancel()
        bus, session = self._bus, self._session
        self._bus = self._session = None
        for conn in (bus, session):
            if conn is not None:
                conn.disconnect()


def _parse_refs(body: list[Any]) -> list[AppRef]:
    """``GetChildren`` returns ``a(so)``; malformed entries are ignored."""
    if not body or not isinstance(body[0], list):
        return []
    refs: list[AppRef] = []
    for item in body[0]:
        if (
            isinstance(item, list | tuple)
            and len(item) == 2  # noqa: PLR2004 - a (bus name, path) pair
            and isinstance(item[0], str)
            and isinstance(item[1], str)
        ):
            refs.append(AppRef(item[0], item[1]))
    return refs
