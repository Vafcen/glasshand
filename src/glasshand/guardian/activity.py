"""User-activity detection (DESIGN.md §1.1, §6 ``USER_ACTIVE``; THREAT_MODEL §5.3 item 4).

Physical input pauses the bridge: XInput2 raw events whose *source device* is not one of the
XTest devices mean a human is using the desktop, and for ``USER_ACTIVE_WINDOW_S`` seconds
afterwards ``check()`` raises ``GlasshandError(USER_ACTIVE)``. Only the event kind and the
source device id are ever read; never keycodes, buttons or coordinates.

XTest classification (documented limits):

* A device is an XTest device only if it is a *slave* (pointer or keyboard) whose name is
  exactly ``Virtual core XTEST pointer`` or ``Virtual core XTEST keyboard``. A name that merely
  contains "XTEST" (``Acme XTEST Mouse``) or differs in case is treated as a physical device,
  so the failure mode of a surprising name is a spurious pause, never missed user input.
* A physical device that deliberately announces exactly those names cannot be told apart by
  the X protocol and would be ignored. That needs an attacker with physical access.
* An event from a device id that is not in the current device list is treated as physical.
  The list is refreshed on every hierarchy-change event, before later events are classified.
"""

import time
from collections.abc import Callable
from typing import Protocol

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import InputDevice, InputEvent, InputEventKind

USER_ACTIVE_WINDOW_S = 3.0
"""How long after the last physical input actions stay blocked (DESIGN.md §6)."""

XTEST_DEVICE_NAMES: frozenset[str] = frozenset(
    {"Virtual core XTEST pointer", "Virtual core XTEST keyboard"}
)
_SLAVE_USES = frozenset({"slave_pointer", "slave_keyboard"})


class ActivitySource(Protocol):
    """The part of ``XConnection`` this module uses (a fake in unit tests)."""

    def input_devices(self) -> tuple[InputDevice, ...]: ...
    def drain_input_events(self) -> tuple[InputEvent, ...]: ...
    def input_fd(self) -> int: ...


def is_xtest_device(device: InputDevice) -> bool:
    """Whether ``device`` is one of the X server's XTest slave devices."""
    return device.use in _SLAVE_USES and device.name in XTEST_DEVICE_NAMES


class ActivityMonitor:
    """Tracks the time of the last event from a non-XTest device."""

    def __init__(
        self,
        source: ActivitySource,
        *,
        window_s: float = USER_ACTIVE_WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._source = source
        self._window_s = window_s
        self._clock = clock
        self._last_user_event: float | None = None
        self._xtest_ids: frozenset[int] = frozenset()
        self._refresh_devices()

    def fileno(self) -> int:
        """File descriptor to ``select()`` on before calling ``poll()``."""
        return self._source.input_fd()

    def poll(self) -> None:
        """Drain pending events and record the time of the last physical one."""
        for event in self._source.drain_input_events():
            if event.kind is InputEventKind.HIERARCHY:
                self._refresh_devices()
            elif event.source_id not in self._xtest_ids:
                self._last_user_event = self._clock()

    def user_active(self, now: float | None = None) -> bool:
        """True while physical input was seen less than the window ago."""
        if self._last_user_event is None:
            return False
        moment = self._clock() if now is None else now
        return moment - self._last_user_event < self._window_s

    def check(self) -> None:
        """Poll, then raise ``USER_ACTIVE`` while a human is using the desktop."""
        self.poll()
        if self.user_active():
            raise GlasshandError(ErrorCode.USER_ACTIVE, "user input in the last 3 s; retry later")

    def _refresh_devices(self) -> None:
        self._xtest_ids = frozenset(
            device.device_id for device in self._source.input_devices() if is_xtest_device(device)
        )
