"""Monitor layout: ids, dead zones and refresh on RandR changes (DESIGN.md §2, §2.1).

X11 has one root window spanning every monitor, and global coordinates are root
coordinates. The monitors need not tile the root: areas on no monitor are *dead zones* and
any point in one (or outside the root) is ``OFF_SCREEN``.

Ids: ``m1`` is the primary monitor (the first one by position when the server marks none),
then ``m2``, ``m3``, ... ordered by ``x`` and then ``y``.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Self

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry, MonitorInfo, XConnection

DEFAULT_REFRESH_S: Final = 1.0
"""Fallback re-read interval for layout changes that send no RandR event."""

OFF_SCREEN: Final = "OFF_SCREEN"
"""Sentinel returned by ``classify``/``monitor_of_rect`` for a point on no monitor.

It can never equal a monitor id (those look like ``m1``)."""


@dataclass(frozen=True, slots=True)
class Monitor:
    """One monitor with its stable-per-layout id, in root coordinates."""

    id: str
    name: str
    primary: bool
    x: int
    y: int
    width: int
    height: int

    def contains(self, x: int, y: int) -> bool:
        """Whether the root point (``x``, ``y``) is on this monitor."""
        return self.x <= x < self.x + self.width and self.y <= y < self.y + self.height


@dataclass(frozen=True, slots=True)
class MonitorLayout:
    """Immutable snapshot of the monitors and the root size."""

    monitors: tuple[Monitor, ...]
    root_width: int
    root_height: int

    @classmethod
    def build(cls, infos: tuple[MonitorInfo, ...], root: Geometry) -> Self:
        """Assign ids to the server's monitors; zero-sized monitors are ignored."""
        usable = [info for info in infos if info.width > 0 and info.height > 0]
        ordered = sorted(usable, key=lambda info: (info.x, info.y))
        primary = next((info for info in ordered if info.primary), None)
        if primary is not None:
            ordered.remove(primary)
            ordered.insert(0, primary)
        monitors = tuple(
            Monitor(
                id=f"m{index}",
                name=info.name,
                primary=info is primary,
                x=info.x,
                y=info.y,
                width=info.width,
                height=info.height,
            )
            for index, info in enumerate(ordered, start=1)
        )
        return cls(monitors=monitors, root_width=root.width, root_height=root.height)

    @classmethod
    def read(cls, conn: XConnection) -> Self:
        """Read the current layout from the server."""
        return cls.build(conn.monitors(), conn.root_geometry())

    def by_id(self, monitor_id: str) -> Monitor | None:
        """The monitor called ``monitor_id``, or ``None``."""
        return next((m for m in self.monitors if m.id == monitor_id), None)

    def monitor_at(self, x: int, y: int) -> Monitor:
        """The monitor holding the root point; ``OFF_SCREEN`` error in a dead zone."""
        if 0 <= x < self.root_width and 0 <= y < self.root_height:
            for monitor in self.monitors:
                if monitor.contains(x, y):
                    return monitor
        msg = f"point ({x}, {y}) is not on any monitor"
        raise GlasshandError(ErrorCode.OFF_SCREEN, msg)

    def classify(self, x: int, y: int) -> str:
        """The id of the monitor holding the point, or ``OFF_SCREEN``."""
        try:
            return self.monitor_at(x, y).id
        except GlasshandError:
            return OFF_SCREEN

    def monitor_of_rect(self, rect: Geometry) -> str:
        """The monitor holding the centre of ``rect`` (DESIGN.md §2.1), or ``OFF_SCREEN``."""
        return self.classify(rect.x + rect.width // 2, rect.y + rect.height // 2)


class MonitorWatcher:
    """Keeps a ``MonitorLayout`` current.

    RandR change events trigger an immediate re-read. Not every layout change produces an event
    (on Xvfb, ``xrandr --setmonitor`` sends none), so the layout is also re-read when
    ``refresh_s`` has passed since the last read. ``poll`` reports only real layout changes.
    """

    def __init__(
        self,
        conn: XConnection,
        *,
        refresh_s: float = DEFAULT_REFRESH_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if refresh_s <= 0:
            msg = "refresh_s must be positive"
            raise ValueError(msg)
        self._conn = conn
        self._refresh_s = refresh_s
        self._clock = clock
        # Subscribe before the first read so a change in between is not missed.
        conn.select_monitor_events()
        self._layout = MonitorLayout.read(conn)
        self._last_read = clock()

    @property
    def layout(self) -> MonitorLayout:
        """The layout as of the last refresh."""
        return self._layout

    def poll(self) -> bool:
        """Re-read the layout on a RandR event or when the refresh interval passed; never blocks.

        Returns ``True`` only when the layout actually changed (queued events cause one read).
        """
        event = self._conn.poll_monitor_change()
        now = self._clock()
        if not event and now - self._last_read < self._refresh_s:
            return False
        layout = MonitorLayout.read(self._conn)
        self._last_read = now
        if layout == self._layout:
            return False
        self._layout = layout
        return True
