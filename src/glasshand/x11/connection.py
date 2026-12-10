"""Typed facade over python-xlib (DESIGN.md §1.2, §5, §6).

This is the only module in ``src/`` that imports ``Xlib``. Everything it exposes uses plain
Python types or small frozen dataclasses, so the rest of the code base stays clean under
``mypy --strict``.

Safety properties:

* The keyboard mapping is read-only. There is deliberately no operation that alters the
  keymap, the modifier mapping or the pointer mapping, and a unit test greps this file to
  keep it that way.
* The display is always named explicitly; ``DISPLAY`` is never consulted. Only local
  displays (``:N``) are accepted and the Unix socket is forced, so no TCP connection is tried.
* Every ``fake_*`` call is followed by a round trip (``sync``), so the server has processed
  the event when the call returns.

Time budget (DESIGN.md §6, "single X request: 1 s"):

python-xlib blocks in ``select`` without a timeout while it waits for a reply, so a frozen
X server would hang the caller. Each request here runs under a watchdog: if it takes longer
than the budget, the connection's socket is shut down, which wakes the blocked call, and
``GlasshandError(TIMEOUT)`` is raised. The connection is unusable afterwards (open a new
one). Bounded: every request issued after ``open`` (replies, flushes, syncs). Not bounded:
``open`` itself (the connection handshake happens inside python-xlib before a socket is
available to interrupt); it talks to a local socket, so this only matters for a hung server.
"""

import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Enum
from typing import Any, Self

from Xlib import XK, X, Xatom, protocol
from Xlib import display as xdisplay
from Xlib import error as xerror
from Xlib.ext import ge, randr, res, xinput
from Xlib.protocol import rq

from glasshand.errors import ErrorCode, GlasshandError

_LOCAL_DISPLAY_RE = re.compile(r":[0-9]{1,4}(\.[0-9]{1,2})?")
"""Only local displays (":N" or ":N.S"); a host part would mean TCP."""

DEFAULT_TIMEOUT_S = 1.0
"""Budget for a single X request (DESIGN.md §6). Callers may only lower it."""

_BUTTON_MASK_SHIFT = 8  # Button1Mask is bit 8 of the pointer state mask.
_MAX_BUTTON = 5
_MAX_KEYCODE = 255
_KEYMAP_BYTES = 32
_XRES_MIN_VERSION = (1, 2)  # XResQueryClientIds appeared in X-Resource 1.2.
_ACTIVE_WINDOW_SOURCE_PAGER = 2  # EWMH source indication: a pager/tool, not an application.
_ALL_PLANES = 0xFFFFFFFF
_BITS_PER_PIXEL = 32
_FRAME_EXTENTS_LEN = 4  # left, right, top, bottom
_MAX_FRAME_DEPTH = 8
_ROOT_DESTINATION_MASK = X.SubstructureRedirectMask | X.SubstructureNotifyMask
_XI2_VERSION = (2, 0)
_XI_EXTENSION = "XInputExtension"
_XI_ACTIVITY_MASK = (
    xinput.RawKeyPressMask
    | xinput.RawButtonPressMask
    | xinput.RawMotionMask
    | xinput.HierarchyChangedMask
)
# Layout of a raw event after the generic-event header; the keycode/button (``detail``) and
# everything after the source device are skipped on purpose (THREAT_MODEL §5.3).
_RAW_EVENT_DATA = rq.Struct(
    rq.Card16("deviceid"),
    rq.Card32("time"),
    rq.Pad(4),
    rq.Card16("sourceid"),
)
_INPUT_DEVICE_USES = {
    xinput.MasterPointer: "master_pointer",
    xinput.MasterKeyboard: "master_keyboard",
    xinput.SlavePointer: "slave_pointer",
    xinput.SlaveKeyboard: "slave_keyboard",
    xinput.FloatingSlave: "floating_slave",
}

MASK_SHIFT = int(X.ShiftMask)
MASK_LOCK = int(X.LockMask)  # CapsLock
MASK_CONTROL = int(X.ControlMask)
MASK_MOD1 = int(X.Mod1Mask)  # usually Alt
MASK_MOD2 = int(X.Mod2Mask)  # usually NumLock
MASK_MOD4 = int(X.Mod4Mask)  # usually Super
MASK_MOD5 = int(X.Mod5Mask)  # usually ISO_Level3_Shift (AltGr)
MODIFIER_BITS = 0xFF
"""The eight modifier bits of an event ``state`` (the rest are buttons and the keyboard group)."""


def keysym_for_name(name: str) -> int:
    """Return the keysym for a key name such as ``"pause"`` or ``"Page_Up"``; 0 if unknown.

    Names are matched case-insensitively by trying the usual spellings (as written, capitalised,
    capitalised per ``_`` part, upper case).
    """
    spellings = (name, name.capitalize(), "_".join(p.capitalize() for p in name.split("_")))
    for spelling in (*spellings, name.upper()):
        keysym = int(XK.string_to_keysym(spelling))
        if keysym:
            return keysym
    return 0


class XConnectionError(Exception):
    """The X connection could not be opened, lacks XTEST, or is closed."""


class InputEventKind(Enum):
    """Kinds of XInput2 events the activity monitor cares about (never their payload)."""

    KEY = "key"
    BUTTON = "button"
    MOTION = "motion"
    HIERARCHY = "hierarchy"  # the device list changed; re-list the devices


@dataclass(frozen=True, slots=True)
class InputEvent:
    """One raw XInput2 event reduced to its kind and source device id.

    For ``HIERARCHY`` the source id carries no meaning (0).
    """

    kind: InputEventKind
    source_id: int


@dataclass(frozen=True, slots=True)
class InputDevice:
    """One XInput2 device. ``use`` is one of ``master_pointer``, ``master_keyboard``,
    ``slave_pointer``, ``slave_keyboard``, ``floating_slave`` or ``unknown``."""

    device_id: int
    name: str
    use: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class Geometry:
    """Position and size of a window, in pixels."""

    x: int
    y: int
    width: int
    height: int


@dataclass(frozen=True, slots=True)
class RawImage:
    """Pixels of a root-window rectangle: ``rgb`` holds ``width * height * 3`` bytes, row by row."""

    width: int
    height: int
    rgb: bytes


@dataclass(frozen=True, slots=True)
class RawFrame:
    """What the window manager drew around a client window.

    ``top`` is the outer rectangle (border included, root coordinates) of the client's
    top-level ancestor, the child of the root: the WM frame under a reparenting window
    manager, the client itself without one. ``None`` when it could not be found (window gone,
    walk too deep). ``extents`` is ``_NET_FRAME_EXTENTS`` as (left, right, top, bottom), or
    ``None`` when the WM does not set it. ``gtk_extents`` is ``_GTK_FRAME_EXTENTS`` (left,
    right, top, bottom): the invisible shadow margin a client-side-decorated GTK window includes
    in its X window, or ``None`` when absent.
    """

    top: Geometry | None
    extents: tuple[int, int, int, int] | None
    gtk_extents: tuple[int, int, int, int] | None = None


@dataclass(frozen=True, slots=True)
class RawWindow:
    """Facts read from one client window; ``geometry`` is in root coordinates.

    Titles are deliberately not part of this record (see ``XConnection.window_title``).
    ``wm_instance`` and ``wm_class`` are empty when ``WM_CLASS`` is missing. ``net_wm_pid`` is
    client-set; ``xres_pid`` comes from the X server (X-Resource) and is ``None`` when the
    server cannot tell.
    """

    xid: int
    wm_instance: str
    wm_class: str
    net_wm_pid: int | None
    xres_pid: int | None
    geometry: Geometry


@dataclass(frozen=True, slots=True)
class MonitorInfo:
    """One RandR 1.5 monitor in root coordinates, as the server reports it."""

    name: str
    primary: bool
    x: int
    y: int
    width: int
    height: int


@dataclass(frozen=True, slots=True)
class PointerState:
    """Result of ``QueryPointer`` in root coordinates.

    ``mask`` is the raw X state mask (modifiers and buttons).
    """

    x: int
    y: int
    mask: int

    @property
    def buttons_down(self) -> frozenset[int]:
        """Buttons 1..5 currently held, derived from the mask."""
        return frozenset(
            button
            for button in range(1, _MAX_BUTTON + 1)
            if self.mask & (1 << (_BUTTON_MASK_SHIFT + button - 1))
        )


@dataclass(frozen=True, slots=True)
class KeyPressEvent:
    """A ``KeyPress`` delivered to this connection (``state`` is the raw modifier mask)."""

    keycode: int
    state: int


@dataclass(frozen=True, slots=True)
class KeyboardMapping:
    """Keysyms for keycodes ``min_keycode``..``max_keycode`` inclusive.

    ``keysyms[i]`` holds the keysyms (one per level/group column) of keycode
    ``min_keycode + i``; 0 means NoSymbol.
    """

    min_keycode: int
    max_keycode: int
    keysyms: tuple[tuple[int, ...], ...]

    def for_keycode(self, keycode: int) -> tuple[int, ...]:
        """Return the keysyms of ``keycode``; raise ``KeyError`` if out of range."""
        if not self.min_keycode <= keycode <= self.max_keycode:
            raise KeyError(keycode)
        return self.keysyms[keycode - self.min_keycode]


_RAW_KINDS = {
    xinput.RawKeyPress: InputEventKind.KEY,
    xinput.RawButtonPress: InputEventKind.BUTTON,
    xinput.RawMotion: InputEventKind.MOTION,
}


class XConnection:
    """One connection to one X display. Not thread-safe; use from a single thread."""

    def __init__(self, display: Any, timeout_s: float) -> None:
        self._display = display
        self._timeout_s = timeout_s
        self._root = display.screen().root
        self._min_keycode = int(display.display.info.min_keycode)
        self._max_keycode = int(display.display.info.max_keycode)
        self._closed = False
        self._timed_out = False
        self._randr_first_event: int | None = None
        self._xres_ok: bool | None = None
        self._xi_major: int | None = None
        self._never_mapped: Any = None

    @classmethod
    def open(cls, display: str, *, timeout_s: float = DEFAULT_TIMEOUT_S) -> Self:
        """Connect to ``display`` (for example ``":99"``) and require the XTEST extension.

        ``display`` is mandatory and never defaults to ``DISPLAY``. ``timeout_s`` is the
        per-request budget; it can only be lowered from the 1 s default.
        """
        if not _LOCAL_DISPLAY_RE.fullmatch(display):
            msg = f"an explicit local display string like ':99' is required, got {display!r}"
            raise ValueError(msg)
        if not 0 < timeout_s <= DEFAULT_TIMEOUT_S:
            msg = f"timeout_s must be in (0, {DEFAULT_TIMEOUT_S}]"
            raise ValueError(msg)
        try:
            # The "unix" host forces the Unix socket: python-xlib would otherwise fall back to
            # TCP (an AF_INET socket) when the Unix socket is missing.
            disp = xdisplay.Display(f"unix{display}")
        except (xerror.DisplayError, OSError) as exc:
            msg = f"cannot open X display {display!r}"
            raise XConnectionError(msg) from exc
        if not disp.has_extension("XTEST"):
            disp.close()
            msg = f"X display {display!r} has no XTEST extension"
            raise XConnectionError(msg)
        return cls(disp, timeout_s)

    # -- lifecycle -------------------------------------------------------------------

    def close(self) -> None:
        """Close the connection. Safe to call more than once."""
        if self._closed:
            return
        self._closed = True
        # The connection may already be torn down by a timeout or by the server.
        with suppress(OSError, xerror.ConnectionClosedError):
            self._display.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- input (XTest) ---------------------------------------------------------------

    def fake_key(self, keycode: int, press: bool) -> None:
        """Press (``True``) or release (``False``) ``keycode`` through XTest."""
        if not self._min_keycode <= keycode <= self._max_keycode:
            msg = f"keycode {keycode} outside {self._min_keycode}..{self._max_keycode}"
            raise ValueError(msg)
        event = X.KeyPress if press else X.KeyRelease
        self._fake_input(event, keycode, 0, 0)

    def fake_button(self, button: int, press: bool) -> None:
        """Press (``True``) or release (``False``) pointer ``button`` (1..255) via XTest."""
        if not 1 <= button <= _MAX_KEYCODE:
            msg = f"button {button} outside 1..{_MAX_KEYCODE}"
            raise ValueError(msg)
        event = X.ButtonPress if press else X.ButtonRelease
        self._fake_input(event, button, 0, 0)

    def fake_motion(self, x: int, y: int) -> None:
        """Move the pointer to absolute root coordinates (``x``, ``y``) via XTest."""
        self._fake_input(X.MotionNotify, 0, x, y)

    def _fake_input(self, event_type: int, detail: int, x: int, y: int) -> None:
        with self._budget():
            self._display.xtest_fake_input(event_type, detail=detail, root=self._root, x=x, y=y)
            self._display.sync()

    # -- queries ---------------------------------------------------------------------

    def keyboard_mapping(self) -> KeyboardMapping:
        """Read the whole keyboard mapping (read-only)."""
        count = self._max_keycode - self._min_keycode + 1
        with self._budget():
            raw = self._display.get_keyboard_mapping(self._min_keycode, count)
        return KeyboardMapping(
            min_keycode=self._min_keycode,
            max_keycode=self._max_keycode,
            keysyms=tuple(tuple(int(sym) for sym in column) for column in raw),
        )

    def query_keymap(self) -> frozenset[int]:
        """Return the keycodes the server currently considers down."""
        with self._budget():
            bits = self._display.query_keymap()
        down: set[int] = set()
        for index in range(min(len(bits), _KEYMAP_BYTES)):
            for bit in range(8):
                if int(bits[index]) & (1 << bit):
                    down.add(index * 8 + bit)
        return frozenset(down)

    def query_pointer(self) -> PointerState:
        """Return the pointer position (root coordinates) and button/modifier mask."""
        with self._budget():
            reply = self._root.query_pointer()
            return PointerState(x=int(reply.root_x), y=int(reply.root_y), mask=int(reply.mask))

    def root_geometry(self) -> Geometry:
        """Return the geometry of the root window (the whole virtual screen)."""
        with self._budget():
            reply = self._root.get_geometry()
            return Geometry(
                x=int(reply.x),
                y=int(reply.y),
                width=int(reply.width),
                height=int(reply.height),
            )

    # -- key grabs (emergency hotkey) --------------------------------------------------

    def grab_key(self, keycode: int, modifiers: int) -> bool:
        """Passively grab ``keycode`` + exactly ``modifiers`` on the root window.

        Uses ``GrabModeAsync`` for both devices. The server's answer is awaited (sync plus a
        catching error handler), so the result is final when the call returns: ``False`` means
        the server refused (typically ``BadAccess``: another client holds the grab).
        """
        if not self._min_keycode <= keycode <= self._max_keycode:
            msg = f"keycode {keycode} outside {self._min_keycode}..{self._max_keycode}"
            raise ValueError(msg)
        catcher = xerror.CatchError(xerror.XError)
        with self._budget():
            self._root.grab_key(
                keycode, modifiers, True, X.GrabModeAsync, X.GrabModeAsync, onerror=catcher
            )
            self._display.sync()
        return catcher.get_error() is None

    def ungrab_key(self, keycode: int, modifiers: int) -> None:
        """Release a grab made by this connection; harmless if there is none."""
        with self._budget():
            self._root.ungrab_key(keycode, modifiers)
            self._display.sync()

    def drain_key_presses(self) -> tuple[KeyPressEvent, ...]:
        """Take every pending event without blocking; return the ``KeyPress`` ones."""
        presses: list[KeyPressEvent] = []
        with self._budget():
            for _ in range(int(self._display.pending_events())):
                event = self._display.next_event()
                if int(event.type) == X.KeyPress:
                    presses.append(KeyPressEvent(keycode=int(event.detail), state=int(event.state)))
        return tuple(presses)

    def fileno(self) -> int:
        """File descriptor of the X socket, for ``select``."""
        return int(self._display.fileno())

    def root_image(self, x: int, y: int, width: int, height: int) -> RawImage:
        """Grab the root-window rectangle as RGB bytes (``GetImage``, ZPixmap).

        The rectangle must lie inside the root window. Only 32-bit-per-pixel TrueColor visuals
        with the usual 0xRRGGBB masks are supported (every modern X server); otherwise
        ``XConnectionError``. The image is what is on screen, so it includes overlapping windows.
        """
        if width <= 0 or height <= 0:
            msg = f"image size {width}x{height} must be positive"
            raise ValueError(msg)
        with self._budget():
            reply = self._root.get_image(x, y, width, height, X.ZPixmap, _ALL_PLANES)
            info = self._display.display.info
            depth = int(reply.depth)
            data = bytes(reply.data)
            fmt = next((f for f in info.pixmap_formats if int(f.depth) == depth), None)
            lsb_first = int(info.image_byte_order) == X.LSBFirst
        if (
            fmt is None
            or int(fmt.bits_per_pixel) != _BITS_PER_PIXEL
            or len(data) < (width * height * 4)
        ):
            msg = f"unsupported root image format (depth {depth})"
            raise XConnectionError(msg)
        rgb = bytearray(width * height * 3)
        # Pixels are 4 bytes: B, G, R, pad on a little-endian server; pad, R, G, B otherwise.
        red, green, blue = (2, 1, 0) if lsb_first else (1, 2, 3)
        rgb[0::3] = data[red : width * height * 4 : 4]
        rgb[1::3] = data[green : width * height * 4 : 4]
        rgb[2::3] = data[blue : width * height * 4 : 4]
        return RawImage(width=width, height=height, rgb=bytes(rgb))

    # -- RandR monitors --------------------------------------------------------------

    def monitors(self) -> tuple[MonitorInfo, ...]:
        """Return the active RandR 1.5 monitors (``GetMonitors``), in server order."""
        if not self._has_randr_monitors():
            msg = "the X server has no RandR 1.5 monitor support"
            raise XConnectionError(msg)
        with self._budget():
            reply = self._root.xrandr_get_monitors(is_active=True)
            return tuple(
                MonitorInfo(
                    name=str(self._display.get_atom_name(info.name)),
                    primary=bool(info.primary),
                    x=int(info.x),
                    y=int(info.y),
                    width=int(info.width_in_pixels),
                    height=int(info.height_in_pixels),
                )
                for info in reply.monitors
            )

    def select_monitor_events(self) -> None:
        """Ask the server for RandR screen, CRTC and output change events on the root."""
        if not self._has_randr_monitors():
            msg = "the X server has no RandR 1.5 monitor support"
            raise XConnectionError(msg)
        mask = (
            randr.RRScreenChangeNotifyMask
            | randr.RRCrtcChangeNotifyMask
            | randr.RROutputChangeNotifyMask
        )
        with self._budget():
            self._root.xrandr_select_input(mask)
            self._display.sync()
            self._randr_first_event = int(self._display.query_extension("RANDR").first_event)

    def poll_monitor_change(self) -> bool:
        """Drain pending events without blocking; ``True`` if any was a RandR change.

        Requires ``select_monitor_events`` to have been called first.
        """
        if self._randr_first_event is None:
            msg = "select_monitor_events() has not been called"
            raise XConnectionError(msg)
        first = self._randr_first_event
        changed = False
        with self._budget():
            for _ in range(int(self._display.pending_events())):
                event = self._display.next_event()
                # RRScreenChangeNotify is first_event + 0, RRNotify is first_event + 1.
                if int(event.type) in (first + randr.RRScreenChangeNotify, first + randr.RRNotify):
                    changed = True
        return changed

    def _has_randr_monitors(self) -> bool:
        return bool(self._display.has_extension("RANDR")) and hasattr(
            self._root, "xrandr_get_monitors"
        )

    # -- windows (EWMH, X-Resource) --------------------------------------------------

    def client_list(self) -> tuple[int, ...]:
        """The window manager's ``_NET_CLIENT_LIST`` (empty if the WM sets none)."""
        with self._budget():
            return self._cardinals(self._root, "_NET_CLIENT_LIST", X.AnyPropertyType)

    def client_list_stacking(self) -> tuple[int, ...]:
        """``_NET_CLIENT_LIST_STACKING``: managed windows bottom to top (empty if unset)."""
        with self._budget():
            return self._cardinals(self._root, "_NET_CLIENT_LIST_STACKING", X.AnyPropertyType)

    def active_window(self) -> int | None:
        """``_NET_ACTIVE_WINDOW`` of the root, or ``None`` if unset or 0."""
        with self._budget():
            values = self._cardinals(self._root, "_NET_ACTIVE_WINDOW", X.AnyPropertyType)
        return values[0] if values and values[0] else None

    def window_facts(self, xid: int) -> RawWindow | None:
        """Read class, PIDs and root-relative geometry of ``xid``; ``None`` if it is gone."""
        with self._budget():
            try:
                win = self._display.create_resource_object("window", xid)
                size = win.get_geometry()
                origin = self._root.translate_coords(win, 0, 0)
                wm_class = win.get_wm_class()
                pids = self._cardinals(win, "_NET_WM_PID", Xatom.CARDINAL)
            except (xerror.BadWindow, xerror.BadDrawable):
                return None
            return RawWindow(
                xid=xid,
                wm_instance=str(wm_class[0]) if wm_class else "",
                wm_class=str(wm_class[1]) if wm_class else "",
                net_wm_pid=pids[0] if pids else None,
                xres_pid=self._xres_pid(xid),
                geometry=Geometry(
                    x=int(origin.x),
                    y=int(origin.y),
                    width=int(size.width),
                    height=int(size.height),
                ),
            )

    def frame_facts(self, xid: int) -> RawFrame:
        """The top-level ancestor rectangle and ``_NET_FRAME_EXTENTS`` of ``xid``.

        Never raises for a vanished window: the answer is then empty and the caller falls back
        to the client rectangle.
        """
        with self._budget():
            try:
                win = self._display.create_resource_object("window", xid)
                extents = self._frame_extents(win)
                top = self._top_level(win)
            except (xerror.BadWindow, xerror.BadDrawable):
                return RawFrame(None, None)
            return RawFrame(top, extents, self._gtk_frame_extents(win))

    def _frame_extents(self, win: Any) -> tuple[int, int, int, int] | None:
        values = self._cardinals(win, "_NET_FRAME_EXTENTS", Xatom.CARDINAL)
        if len(values) != _FRAME_EXTENTS_LEN:
            return None
        return (values[0], values[1], values[2], values[3])

    def _gtk_frame_extents(self, win: Any) -> tuple[int, int, int, int] | None:
        values = self._cardinals(win, "_GTK_FRAME_EXTENTS", Xatom.CARDINAL)
        if len(values) != _FRAME_EXTENTS_LEN:
            return None
        return (values[0], values[1], values[2], values[3])

    def _top_level(self, win: Any) -> Geometry | None:
        """Outer rectangle of ``win``'s top-level ancestor (the child of the root)."""
        current = self._top_level_window(win)
        if current is None:
            return None
        size = current.get_geometry()
        border = int(size.border_width)
        origin = self._root.translate_coords(current, 0, 0)
        return Geometry(
            x=int(origin.x) - border,
            y=int(origin.y) - border,
            width=int(size.width) + 2 * border,
            height=int(size.height) + 2 * border,
        )

    def _top_level_window(self, win: Any) -> Any | None:
        """Walk up to the child of the root (at most ``_MAX_FRAME_DEPTH`` levels)."""
        root_id = int(self._root.id)
        current = win
        for _ in range(_MAX_FRAME_DEPTH):
            parent_ref = current.query_tree().parent
            # python-xlib answers a plain 0 (X.NONE) instead of a window for "no parent".
            parent = int(getattr(parent_ref, "id", parent_ref))
            if parent == root_id:
                return current
            if parent == 0:  # the window is the root itself or detached
                return None
            current = self._display.create_resource_object("window", parent)
        return None

    def top_level_of(self, xid: int) -> int | None:
        """The top-level ancestor (child of the root) of ``xid``; ``None`` if it is gone."""
        with self._budget():
            try:
                win = self._display.create_resource_object("window", xid)
                top = self._top_level_window(win)
            except (xerror.BadWindow, xerror.BadDrawable):
                return None
            return None if top is None else int(top.id)

    def top_level_at(self, x: int, y: int) -> int | None:
        """The topmost mapped child of the root containing root point ``(x, y)``, if any.

        This sees every top-level window, override-redirect ones included (menus, tooltips,
        notifications, the shell's own windows), which the EWMH client list does not.
        """
        with self._budget():
            reply = self._root.translate_coords(self._root, x, y)
            child = int(getattr(reply.child, "id", reply.child))
        return child or None

    # -- who gets the input ------------------------------------------------------------

    def input_grabbed(self) -> bool:
        """Whether another client holds the keyboard or the pointer (an active grab).

        gnome-shell grabs both while it is modal: a polkit or keyring prompt, the run dialog,
        the overview, a panel menu. An open menu of an application does the same.

        It asks for both grabs on a window that is never mapped. The server first looks for a
        grab of another client (``AlreadyGrabbed``) and then at the window (``GrabNotViewable``),
        so the question has no side effect: no grab, no focus event.
        """
        with self._budget():
            if self._never_mapped is None:
                self._never_mapped = self._root.create_window(
                    -1, -1, 1, 1, 0, 0, X.InputOnly, override_redirect=True
                )
            win = self._never_mapped
            answers = (
                win.grab_keyboard(True, X.GrabModeAsync, X.GrabModeAsync, X.CurrentTime),
                win.grab_pointer(
                    True, 0, X.GrabModeAsync, X.GrabModeAsync, X.NONE, X.NONE, X.CurrentTime
                ),
            )
        return any(int(answer) != X.GrabNotViewable for answer in answers)

    def menu_open(self, pid: int) -> bool:
        """Whether a menu, popover or similar pop-up window of process ``pid`` is on screen."""
        with self._budget():
            for win in reversed(self._root.query_tree().children):
                try:
                    attributes = win.get_attributes()
                    if (
                        attributes.override_redirect
                        and attributes.map_state == X.IsViewable
                        and attributes.win_class == X.InputOutput
                        and not self._is_tooltip(win)
                        and self._xres_pid(int(win.id)) == pid
                    ):
                        return True
                except xerror.BadWindow:  # it vanished meanwhile
                    continue
        return False

    def _is_tooltip(self, win: Any) -> bool:
        types = self._cardinals(win, "_NET_WM_WINDOW_TYPE", Xatom.ATOM)
        return self._display.get_atom("_NET_WM_WINDOW_TYPE_TOOLTIP") in types

    def window_title(self, xid: int) -> str | None:
        """``_NET_WM_NAME``, else ``WM_NAME``; ``None`` if the window has none or is gone.

        Titles are untrusted data and may leak content: only call this for allowed windows.
        """
        with self._budget():
            try:
                win = self._display.create_resource_object("window", xid)
                for name in ("_NET_WM_NAME", "WM_NAME"):
                    prop = win.get_full_property(self._display.get_atom(name), X.AnyPropertyType)
                    if prop is None:
                        continue
                    value = prop.value
                    if isinstance(value, bytes):
                        value = value.decode("utf-8" if name == "_NET_WM_NAME" else "latin-1")
                    return str(value)
            except (xerror.BadWindow, UnicodeDecodeError):
                return None
        return None

    def activate_window(self, xid: int) -> None:
        """Ask the window manager to activate ``xid`` (``_NET_ACTIVE_WINDOW``, source 2)."""
        with self._budget():
            event = protocol.event.ClientMessage(
                window=self._display.create_resource_object("window", xid),
                client_type=self._display.get_atom("_NET_ACTIVE_WINDOW"),
                data=(32, [_ACTIVE_WINDOW_SOURCE_PAGER, X.CurrentTime, 0, 0, 0]),
            )
            self._root.send_event(event, event_mask=_ROOT_DESTINATION_MASK)
            self._display.sync()

    def _cardinals(self, win: Any, atom_name: str, prop_type: int) -> tuple[int, ...]:
        prop = win.get_full_property(self._display.get_atom(atom_name), prop_type)
        if prop is None:
            return ()
        return tuple(int(v) for v in prop.value)

    def _xres_pid(self, xid: int) -> int | None:
        """PID the X server derives from the client's socket (``XResQueryClientIds``)."""
        if self._xres_ok is None:
            self._xres_ok = False
            if self._display.has_extension("X-Resource"):
                version = self._display.res_query_version()
                self._xres_ok = (
                    int(version.server_major),
                    int(version.server_minor),
                ) >= _XRES_MIN_VERSION
        if not self._xres_ok:
            return None
        try:
            reply = self._display.res_query_client_ids([(xid, res.LocalClientPIDMask)])
        except xerror.XError:  # the resource vanished or the server refused: no PID
            return None
        for entry in reply.ids:
            if int(entry.spec.mask) == res.LocalClientPIDMask and entry.value:
                return int(entry.value[0])
        return None

    # -- XInput2 activity events (only type and source device are read) --------------

    def select_input_events(self) -> None:
        """Select raw key/button/motion and hierarchy events on the root for all devices.

        Requires XInput 2.0 or newer. Raw events carry no window or position here: only the
        event kind and source device id are ever read (see ``drain_input_events``).
        """
        if not self._display.has_extension(_XI_EXTENSION):
            msg = "the X server has no XInput extension"
            raise XConnectionError(msg)
        with self._budget():
            version = self._display.xinput_query_version()
            if (int(version.major_version), int(version.minor_version)) < _XI2_VERSION:
                msg = "the X server does not support XInput 2"
                raise XConnectionError(msg)
            major = int(self._display.query_extension(_XI_EXTENSION).major_opcode)
            for evtype in (xinput.RawKeyPress, xinput.RawButtonPress, xinput.RawMotion):
                self._display.ge_add_event_data(major, evtype, _RAW_EVENT_DATA)
            self._root.xinput_select_events([(xinput.AllDevices, _XI_ACTIVITY_MASK)])
            self._display.sync()
            self._xi_major = major

    def input_devices(self) -> tuple[InputDevice, ...]:
        """List all XInput2 devices (masters and slaves)."""
        with self._budget():
            reply = self._display.xinput_query_device(xinput.AllDevices)
            return tuple(
                InputDevice(
                    device_id=int(info.deviceid),
                    name=str(info.name),
                    use=_INPUT_DEVICE_USES.get(int(info.use), "unknown"),
                    enabled=bool(info.enabled),
                )
                for info in reply.devices
            )

    def input_fd(self) -> int:
        """File descriptor of the connection, for ``select()``."""
        return int(self._display.fileno())

    def drain_input_events(self) -> tuple[InputEvent, ...]:
        """Drain pending events without blocking; keep only (kind, source device id).

        Requires ``select_input_events``. Keycodes, buttons and coordinates are never read.
        Other events on this connection are discarded, so use a connection of its own.
        """
        if self._xi_major is None:
            msg = "select_input_events() has not been called"
            raise XConnectionError(msg)
        found: list[InputEvent] = []
        with self._budget():
            for _ in range(int(self._display.pending_events())):
                event = self._display.next_event()
                if (
                    int(event.type) & 0x7F != ge.GenericEventCode
                    or int(event.extension) != self._xi_major
                ):
                    continue
                evtype = int(event.evtype)
                if evtype == xinput.HierarchyChanged:
                    found.append(InputEvent(InputEventKind.HIERARCHY, 0))
                    continue
                kind = _RAW_KINDS.get(evtype)
                if kind is not None:
                    found.append(InputEvent(kind, int(event.data["sourceid"])))
        return tuple(found)

    # -- time budget -----------------------------------------------------------------

    def _on_timeout(self) -> None:
        self._timed_out = True
        # SHUT_RDWR wakes the blocked select; the socket may already be gone.
        with suppress(OSError):
            self._display.display.socket.shutdown(2)

    @contextmanager
    def _budget(self) -> Iterator[None]:
        """Run one X request under the time budget; see the module docstring."""
        if self._closed:
            msg = "X connection is closed"
            raise XConnectionError(msg)
        if self._timed_out:
            msg = "X connection was shut down after a timeout"
            raise XConnectionError(msg)
        timer = threading.Timer(self._timeout_s, self._on_timeout)
        timer.daemon = True
        timer.start()
        try:
            yield
        except Exception as exc:
            if self._timed_out:
                raise GlasshandError(ErrorCode.TIMEOUT, "X request timed out") from exc
            raise
        finally:
            timer.cancel()
