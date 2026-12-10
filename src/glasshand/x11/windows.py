"""Windows: stable ids, policy facts, exe lookup and the screen-lock check (DESIGN.md §2, §3.2).

The X reads live in the ``XConnection`` facade; this module assigns ids and joins the facts the
policy needs (``WindowInfo``). Titles are untrusted and may leak content, so they are never part
of the listing: the caller asks for one only for a window the allowlist let through.
"""

import asyncio
import logging
from dataclasses import dataclass
from pathlib import Path

from dbus_fast import BusType, Message, MessageFlag, MessageType
from dbus_fast.aio import MessageBus

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import WindowInfo
from glasshand.x11.connection import Geometry, RawFrame, RawWindow, XConnection
from glasshand.x11.monitors import MonitorLayout

_LOG = logging.getLogger(__name__)

SCREENSAVER_TIMEOUT_S = 1.5
"""Budget for the ``GetActive`` call (DESIGN.md §6, single D-Bus call)."""

_SCREENSAVER_NAME = "org.gnome.ScreenSaver"
_SERVICE_ABSENT_ERRORS = frozenset(
    {"org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner"}
)

_state = {"absent_logged": False}


def exe_of(pid: int | None) -> str | None:
    """The resolved ``/proc/<pid>/exe``, or ``None`` if there is no PID or it is unreadable."""
    if pid is None or pid <= 0:
        return None
    try:
        return str(Path(f"/proc/{pid}/exe").resolve(strict=True))
    except OSError:
        return None


@dataclass(frozen=True, slots=True)
class WindowSnapshot:
    """One window as listed: its short id, policy facts, geometry and monitor.

    ``geometry`` is the client rectangle. ``frame`` is the window manager's decorated
    rectangle (title bar, borders), never smaller than ``geometry``; ``None`` means unknown and
    ``outer`` then falls back to the client rectangle. ``gtk_extents`` is ``_GTK_FRAME_EXTENTS``
    (left, right, top, bottom), the invisible shadow margins of a client-side-decorated GTK
    window, which the X window includes but its accessible frame does not. ``decorated`` is the
    client grown by ``_NET_FRAME_EXTENTS``: unlike ``frame``, without the invisible shadow that
    mutter's frame windows have around the title bar.
    """

    id: str
    xid: int
    info: WindowInfo
    geometry: Geometry
    monitor: str
    active: bool
    frame: Geometry | None = None
    gtk_extents: tuple[int, int, int, int] | None = None
    decorated: Geometry | None = None

    @property
    def outer(self) -> Geometry:
        """The rectangle to hide when masking: the frame, else the client rectangle."""
        return self.frame if self.frame is not None else self.geometry

    @property
    def rects(self) -> tuple[Geometry, ...]:
        """The rectangles a toolkit may report as this window's: client, frame, decorated."""
        both = (self.geometry, self.outer)
        return both if self.decorated is None else (*both, self.decorated)


def frame_rect(client: Geometry, frame: RawFrame) -> Geometry:
    """Union of the top-level ancestor and the client grown by ``_NET_FRAME_EXTENTS``.

    Whichever is larger wins on each side, so the result always contains the client rectangle
    (a lying or missing property can only be ignored, never shrink the mask).
    """
    left, top, right, bottom = client.x, client.y, client.x + client.width, client.y + client.height
    if frame.extents is not None:
        ext_left, ext_right, ext_top, ext_bottom = frame.extents
        left, top = left - ext_left, top - ext_top
        right, bottom = right + ext_right, bottom + ext_bottom
    if frame.top is not None:
        left, top = min(left, frame.top.x), min(top, frame.top.y)
        right = max(right, frame.top.x + frame.top.width)
        bottom = max(bottom, frame.top.y + frame.top.height)
    return Geometry(left, top, right - left, bottom - top)


class WindowTracker:
    """Hands out ``w1``, ``w2``, ... per X window and lists the managed windows."""

    def __init__(self, conn: XConnection) -> None:
        self._conn = conn
        self._ids: dict[int, str] = {}
        self._next = 1

    def _id_for(self, xid: int) -> str:
        known = self._ids.get(xid)
        if known is None:
            known = f"w{self._next}"
            self._next += 1
            self._ids[xid] = known
        return known

    def list_windows(self, layout: MonitorLayout) -> tuple[WindowSnapshot, ...]:
        """The window manager's client list, in its order; vanished windows are skipped.

        Ids of windows that left the list are forgotten (and never reused).
        """
        xids = self._conn.client_list()
        active = self._conn.active_window()
        snapshots: list[WindowSnapshot] = []
        for xid in xids:
            raw = self._conn.window_facts(xid)
            if raw is not None:
                snapshots.append(self._snapshot(raw, layout, active))
        listed = {snap.xid for snap in snapshots}
        self._ids = {xid: wid for xid, wid in self._ids.items() if xid in listed}
        return tuple(snapshots)

    def active_window(self, layout: MonitorLayout) -> WindowSnapshot | None:
        """The window ``_NET_ACTIVE_WINDOW`` points at, or ``None`` (unset or unmanaged)."""
        xid = self._conn.active_window()
        if xid is None:
            return None
        raw = self._conn.window_facts(xid)
        return None if raw is None else self._snapshot(raw, layout, xid)

    def xid_of(self, window_id: str) -> int:
        """The X window of ``window_id``; ``STALE_ID`` if it is unknown or gone."""
        for xid, wid in self._ids.items():
            if wid == window_id:
                return xid
        raise GlasshandError(ErrorCode.STALE_ID, f"window {window_id} no longer exists")

    def title_of(self, window: WindowSnapshot) -> str | None:
        """The window title. Call only for windows the allowlist accepted."""
        return self._conn.window_title(window.xid)

    def activate(self, window_id: str) -> None:
        """Ask the window manager to activate ``window_id`` (``STALE_ID`` if unknown)."""
        self._conn.activate_window(self.xid_of(window_id))

    def _snapshot(
        self, raw: RawWindow, layout: MonitorLayout, active: int | None
    ) -> WindowSnapshot:
        info = WindowInfo(
            wm_instance=raw.wm_instance,
            wm_class=raw.wm_class,
            exe=exe_of(raw.xres_pid),
            xres_pid=raw.xres_pid,
            net_wm_pid=raw.net_wm_pid,
        )
        facts = self._conn.frame_facts(raw.xid)
        return WindowSnapshot(
            id=self._id_for(raw.xid),
            xid=raw.xid,
            info=info,
            geometry=raw.geometry,
            monitor=layout.monitor_of_rect(raw.geometry),
            active=raw.xid == active,
            frame=frame_rect(raw.geometry, facts),
            gtk_extents=facts.gtk_extents,
            decorated=frame_rect(raw.geometry, RawFrame(None, facts.extents)),
        )


# --------------------------------------------------------------------------------------------
# Screen lock
# --------------------------------------------------------------------------------------------


async def _ask_screensaver() -> Message:
    """Call ``org.gnome.ScreenSaver.GetActive`` on the session bus and return the reply."""
    bus = await MessageBus(bus_type=BusType.SESSION).connect()
    try:
        return await bus.call(
            Message(
                destination=_SCREENSAVER_NAME,
                path="/org/gnome/ScreenSaver",
                interface=_SCREENSAVER_NAME,
                member="GetActive",
                # Never let the query start a service: on a non-GNOME session, activation could
                # launch a GNOME component; an absent service must stay absent.
                flags=MessageFlag.NO_AUTOSTART,
            )
        )
    finally:
        bus.disconnect()


async def screen_locked() -> bool:
    """Whether the screen is locked; fails closed.

    ``False`` when the screensaver service does not exist (not GNOME; logged once). ``True``
    when it answers "active" and on every error, timeout or odd reply.
    """
    try:
        async with asyncio.timeout(SCREENSAVER_TIMEOUT_S):
            reply = await _ask_screensaver()
    except Exception:  # fail closed on any bus problem, including a timeout
        _LOG.warning("screen lock state unknown, treating the screen as locked", exc_info=True)
        return True
    if reply.message_type is MessageType.ERROR:
        if reply.error_name in _SERVICE_ABSENT_ERRORS:
            if not _state["absent_logged"]:
                _state["absent_logged"] = True
                _LOG.info(
                    "%s is not on the session bus; assuming the screen is unlocked",
                    _SCREENSAVER_NAME,
                )
            return False
        _LOG.warning("GetActive failed with %s; treating the screen as locked", reply.error_name)
        return True
    unlocked = (
        reply.message_type is MessageType.METHOD_RETURN
        and bool(reply.body)
        and reply.body[0] is False
    )
    return not unlocked
