"""The worker's MCP tools: status, windows, screenshot, act and launch (DESIGN.md §3).

This module decides and formats; every effect goes through an injected service (desktop facts,
keyboard, pointer, screenshots, the guardian link, the launcher, audit, rate limiter), so it is
tested with fakes. ``server/worker.py`` wires the real ones.

Every ``act`` step passes the same gates, in this order (THREAT_MODEL.md §5.3-5.5):

1. stopped? (local latch, the stop file, then the guardian's ``STATE``: a stop is latched and an
   unreachable guardian counts as a stop);
2. user active? (the guardian saw physical input in the last 3 s);
3. screen locked? (fails closed);
4. policy on the target window: allowlist (WM_CLASS + executable + X-Resource PID), sensitive
   windows, forbidden chords, and the focused element: with AT-SPI it must classify as not
   sensitive (a11y/sensitive.py), without AT-SPI typing needs ``type_without_a11y``;
5. rate limiter (the batch's ``act`` token is taken at step 1);
6. the input module.

While text is typed, the focused element is re-classified before every chunk of 20 characters
(a sensitive or unknown verdict stops with PASSWORD_FIELD), and gates 1-2 and the focused
window are re-checked before every character, so
an emergency stop, user input or a focus change aborts at the next character.

The batch stops at the first error: ``error STEP i/n CODE: message · done: k`` plus the changes of
the completed steps. Every step is audited: typed text only as length and character classes,
window titles never.

The handlers run on the event loop's thread and block it while X work is done. That is deliberate:
there is one client, requests are serialised anyway, all X access stays on one thread (the facade
is not thread-safe), and a signal handler that raises reaches the running step so its ``finally``
blocks release every key.
"""

import asyncio
import base64
import contextlib
import logging
import math
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol

import mcp_types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from glasshand import __version__
from glasshand.a11y import view as a11y_view
from glasshand.a11y.actions import (
    ElementFacts,
    element_showing,
    facts_of,
    find_node,
    query_shown,
)
from glasshand.a11y.diff import diff as a11y_diff
from glasshand.a11y.element import Extents, on_screen, window_offset
from glasshand.a11y.ids import ElementIds, ObjectRef
from glasshand.a11y.sensitive import Classifier, classify
from glasshand.a11y.tree import A11yTree
from glasshand.config import AppConfig, Config
from glasshand.config import Limits as ConfigLimits
from glasshand.errors import ErrorCode, GlasshandError, format_error
from glasshand.guardian.journal import GuardianState, JournalError
from glasshand.guardian.stopfile import stop_requested
from glasshand.input.keyboard import CHUNK_CHARS, BeforeChunk, FocusCheck
from glasshand.security.audit import AuditLog, Point, SecurityEvent, StepType, Target
from glasshand.security.policy import (
    ChordError,
    check_window,
    is_forbidden,
    is_sensitive_window,
    key_allowed_in_sensitive,
    parse_chord,
)
from glasshand.security.ratelimit import LimitKind, RateLimiter, check_batch_size
from glasshand.security.ratelimit import Limits as RateLimits
from glasshand.server.changes import NO_CHANGE, Snapshot, Thumbnail, sanitize, summarize
from glasshand.server.schemas import TOOLS
from glasshand.x11.capture import DEFAULT_MAX_SIDE, Screenshot
from glasshand.x11.monitors import OFF_SCREEN, MonitorLayout
from glasshand.x11.windows import WindowSnapshot

_LOG = logging.getLogger(__name__)

MAX_TYPE_CHARS: Final = 2000
MAX_WAIT_MS: Final = 10_000
MAX_SETTLE_MS: Final = 5000
DEFAULT_SETTLE_MS: Final = 300
DEFAULT_SCROLL_AMOUNT: Final = 3
MAX_PACING_WAIT_S: Final = 2.0
"""Longest pause the typing pacer waits for the rate limiter; a longer one is an error."""
LAUNCH_POLL_S: Final = 0.1
MAX_TITLE_CHARS: Final = 60
MAX_CLASS_CHARS: Final = 24

STOPPED_MESSAGE: Final = "emergency stop active; remove the stop file and restart the bridge"
USER_ACTIVE_MESSAGE: Final = "user input in the last 3 s; retry later"

_BUTTONS: Final = {"left": 1, "middle": 2, "right": 3}
_RETURN_MODES: Final = ("changes", "none", "view", "screenshot")
_ELEMENT_ID_RE: Final = re.compile(r"e[1-9][0-9]{0,6}")
_A11Y_DOWN: Final = frozenset({ErrorCode.A11Y_UNAVAILABLE, ErrorCode.TIMEOUT})
"""Errors of a tree read that turn a ``view`` into the no-AT-SPI fallback text."""
RECHECK_AFTER_S: Final = 0.1
"""Longest wait between the checks on an ``into`` target and the insert without redoing them."""
_PROBES: Final = ((0.5, 0.5), (0.2, 0.2), (0.8, 0.2), (0.2, 0.8), (0.8, 0.8))
"""Points of a window, as fractions of its size, tried to see whether anything covers it."""
BEFORE_READ_CAP_S: Final = 2.0
"""Longest the tree read before the first step may take: a slow app must not stall the batch."""
MAX_OFFSET: Final = 1_000_000
MAX_UNTIL_CHARS: Final = 100
WAIT_POLL_S: Final = 0.2
"""Least time between two tree reads of a ``wait until``."""
MIN_POLL_READ_S: Final = 0.05
_POLICY_CODES: Final = frozenset(
    {
        ErrorCode.APP_NOT_ALLOWED,
        ErrorCode.PASSWORD_FIELD,
        ErrorCode.FORBIDDEN_KEY,
        ErrorCode.A11Y_UNAVAILABLE,
    }
)


# --------------------------------------------------------------------------------------------
# Services (real ones in server/worker.py, fakes in the unit tests)
# --------------------------------------------------------------------------------------------


class Desktop(Protocol):
    """Read-mostly desktop facts and window activation."""

    def layout(self) -> MonitorLayout: ...

    def windows(self) -> tuple[WindowSnapshot, ...]:
        """Managed windows in stacking order, bottom to top."""

    def focused(self) -> WindowSnapshot | None: ...

    def active_xid(self) -> int | None:
        """The X id of the focused window (one cheap round trip; used per typed character)."""

    def title(self, window: WindowSnapshot) -> str | None: ...

    def activate(self, window_id: str) -> None: ...

    def top_level_at(self, x: int, y: int) -> int | None:
        """The topmost top-level window at a root point, override-redirect ones included."""

    def top_level_of(self, window: WindowSnapshot) -> int | None:
        """The top-level window (WM frame, or the client itself) holding ``window``."""

    def input_taken(self, window: WindowSnapshot) -> bool:
        """Whether something other than ``window`` or its menus takes every key and click."""


class Keys(Protocol):
    """``input.keyboard.Keyboard``."""

    def press_chord(self, chord: str) -> None: ...

    def check_text(self, text: str) -> None: ...

    def type_text(
        self, text: str, focus_check: FocusCheck, *, before_chunk: BeforeChunk | None = None
    ) -> None: ...


class Mouse(Protocol):
    """``input.pointer.Pointer``."""

    def click(self, x: int, y: int, button: int = 1, count: int = 1) -> None: ...

    def scroll(self, x: int, y: int, direction: str, amount: int) -> None: ...

    def drag(self, start: tuple[int, int], end: tuple[int, int]) -> None: ...


class Shots(Protocol):
    """``x11.capture.Screenshots``."""

    def capture(  # noqa: PLR0913 - mirrors Screenshots.capture
        self,
        *,
        monitor: str | None = None,
        window: str | None = None,
        region: Sequence[int] | None = None,
        in_screenshot: str | None = None,
        max_side: int = DEFAULT_MAX_SIDE,
        gray: bool = False,
    ) -> Screenshot: ...

    def to_root(self, screenshot_id: str | None, x: float, y: float) -> tuple[int, int]: ...


class Guardian(Protocol):
    """The worker's end of the journal (``JournalClient``), for ``STATE``."""

    def state(self) -> GuardianState: ...


class Launcher(Protocol):
    """Starts an allowlisted app (``server/launch.py``)."""

    def start(self, app: AppConfig) -> None: ...


class A11yHealth(Protocol):
    """The AT-SPI client's life cycle and its ``status`` text (``a11y/bus.py``)."""

    async def connect(self) -> object: ...

    async def close(self) -> None: ...

    def status_text(self) -> str: ...


class Elements(Protocol):
    """Acts on single elements (``a11y.actions.ElementOps``)."""

    async def facts(self, ref: ObjectRef) -> ElementFacts: ...

    async def do_default_action(self, ref: ObjectRef) -> bool: ...

    async def grab_focus(self, ref: ObjectRef) -> bool: ...

    async def insert_text(self, ref: ObjectRef, text: str) -> None: ...


TreeReader = Callable[[WindowSnapshot, str | None], Awaitable[A11yTree]]
"""Reads the accessibility tree of a window (and its title, a tie-breaker); bounded by the
view timeout. Raises ``A11Y_UNAVAILABLE`` / ``TIMEOUT`` when AT-SPI cannot answer."""
ExtentsReader = Callable[[ObjectRef, bool], Awaitable[Extents | None]]
"""Re-reads the extents of one element (``None``: not showing): in screen coordinates, or
relative to its top-level window when the flag is true."""


@dataclass(frozen=True, slots=True)
class Services:
    """Everything the tools act through."""

    config: Config
    desktop: Desktop
    keyboard: Keys
    pointer: Mouse
    screenshots: Shots
    thumbnail: Callable[[str], Thumbnail | None]
    """Masked grayscale thumbnail of a monitor (by id) for the change summary."""
    guardian: Guardian
    launcher: Launcher
    audit: AuditLog
    limiter: RateLimiter
    stop_file: Path
    screen_locked: Callable[[], Awaitable[bool]]
    clock: Callable[[], float]
    sleep: Callable[[float], None]
    notices: tuple[str, ...] = ()
    """Startup warnings shown by ``status`` (e.g. a stop hotkey that could not be grabbed)."""
    a11y: A11yHealth | None = None
    """The AT-SPI client; ``None`` reports ``a11y: unavailable`` (O6)."""
    classify_focus: Classifier | None = None
    """Classifies the focused element of a window (phase 3); ``None``, or a ``None`` verdict,
    means AT-SPI is unavailable and only ``type_without_a11y`` apps may be typed into."""
    read_tree: TreeReader | None = None
    """Feeds ``view`` and ``return: "view"``; ``None`` gives the no-AT-SPI fallback text."""
    read_extents: ExtentsReader | None = None
    """Resolves element-id targets of ``act`` to a point; ``None`` refuses them."""
    elements: Elements | None = None
    """Default action, text insertion and focus by element; ``None`` keeps id clicks on the
    pointer and refuses ``into``."""


def app_for_window(config: Config, window: WindowSnapshot) -> AppConfig | None:
    """The allowlisted app ``window`` belongs to (WM_CLASS + exe + PIDs), or ``None``."""
    return next((app for app in config.apps if check_window(window.info, (app,)).allowed), None)


def is_allowed_window(config: Config, window: WindowSnapshot) -> bool:
    """Whether ``window`` belongs to an allowlisted app."""
    return app_for_window(config, window) is not None


def rate_limits(limits: ConfigLimits) -> RateLimits:
    """The rate limiter settings for the configured limits (bursts keep their defaults)."""
    return RateLimits(
        act_rate=limits.act_per_s,
        act_burst=limits.act_burst,
        type_rate=limits.type_chars_per_s,
        click_rate=limits.clicks_per_s,
        screenshot_rate=limits.screenshots_per_s,
        view_rate=limits.views_per_s,
        launch_rate=limits.launches_per_s,
    )


# --------------------------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------------------------


def _invalid(message: str) -> GlasshandError:
    return GlasshandError(ErrorCode.INVALID_ARGS, message)


def _only(args: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(args) - allowed)
    if unknown:
        raise _invalid(f"unknown key(s) in {where}: {', '.join(unknown)}")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _int(value: object, where: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise _invalid(f"{where} must be an integer {low}..{high}")
    return value


def _opt_str(args: Mapping[str, Any], key: str) -> str | None:
    value = args.get(key)
    if value is not None and (not isinstance(value, str) or not value):
        raise _invalid(f"{key} must be a non-empty string")
    return value


type PointerTarget = tuple[int, int] | str
"""A pointer target: root-or-screenshot-space ``(x, y)``, or an element id ``e<n>``."""


def _element_id(value: object, where: str) -> str:
    if not isinstance(value, str) or _ELEMENT_ID_RE.fullmatch(value) is None:
        raise _invalid(f"{where} must be an element id such as e12")
    return value


def _point(value: object, where: str) -> PointerTarget:
    if isinstance(value, str):
        return _element_id(value, where)
    if (
        not isinstance(value, list)
        or len(value) != 2  # noqa: PLR2004 - [x, y]
        or not all(_is_int(v) for v in value)
    ):
        raise _invalid(f"{where} must be [x, y] with integers or an element id")
    return int(value[0]), int(value[1])


@dataclass(frozen=True, slots=True)
class ClickStep:
    point: PointerTarget
    space: str | None
    button: int
    count: int


@dataclass(frozen=True, slots=True)
class TypeStep:
    text: str
    into: str | None = None


@dataclass(frozen=True, slots=True)
class KeyStep:
    chord: str


@dataclass(frozen=True, slots=True)
class ScrollStep:
    point: PointerTarget
    space: str | None
    direction: str
    amount: int


@dataclass(frozen=True, slots=True)
class DragStep:
    start: PointerTarget
    end: PointerTarget
    space: str | None


@dataclass(frozen=True, slots=True)
class FocusStep:
    window: str


@dataclass(frozen=True, slots=True)
class WaitStep:
    ms: int = 0
    until: str | None = None
    """An element id to wait for."""
    query: str | None = None
    """Or a case-insensitive substring of a shown node's name or role."""
    timeout_ms: int | None = None


Step = ClickStep | TypeStep | KeyStep | ScrollStep | DragStep | FocusStep | WaitStep

_STEP_TYPES: Final[dict[type, StepType]] = {
    ClickStep: StepType.CLICK,
    TypeStep: StepType.TYPE,
    KeyStep: StepType.KEY,
    ScrollStep: StepType.SCROLL,
    DragStep: StepType.DRAG,
    FocusStep: StepType.FOCUS,
    WaitStep: StepType.WAIT,
}
_ACTIONS: Final = frozenset(step.value for step in StepType)
_EXTRAS: Final[dict[str, frozenset[str]]] = {
    "click": frozenset({"in", "button", "count"}),
    "type": frozenset({"into"}),
    "key": frozenset(),
    "scroll": frozenset({"in", "at", "amount"}),
    "drag": frozenset({"in"}),
    "focus": frozenset(),
    "wait": frozenset(),
}


def _parse_click(raw: Mapping[str, Any], value: object, space: str | None) -> Step:
    button = raw.get("button", "left")
    if not isinstance(button, str) or button not in _BUTTONS:  # a list or dict is unhashable
        raise _invalid("button must be left, right or middle")
    count = _int(raw.get("count", 1), "count", 1, 3)
    return ClickStep(_point(value, "click"), space, _BUTTONS[button], count)


def _parse_type(raw: Mapping[str, Any], value: object, _space: str | None) -> Step:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_TYPE_CHARS:
        raise _invalid(f"type takes a string of 1..{MAX_TYPE_CHARS} characters")
    into = _element_id(raw["into"], "into") if "into" in raw else None
    return TypeStep(value, into)


def _parse_key(_raw: Mapping[str, Any], value: object, _space: str | None) -> Step:
    if not isinstance(value, str) or not value:
        raise _invalid("key takes a chord such as 'ctrl+s'")
    return KeyStep(value)


def _parse_scroll(raw: Mapping[str, Any], value: object, space: str | None) -> Step:
    if value not in ("up", "down", "left", "right"):
        raise _invalid("scroll takes up, down, left or right")
    if "at" not in raw:
        raise _invalid("scroll needs 'at': [x, y]")
    amount = _int(raw.get("amount", DEFAULT_SCROLL_AMOUNT), "amount", 1, 50)
    return ScrollStep(_point(raw["at"], "at"), space, str(value), amount)


def _parse_drag(_raw: Mapping[str, Any], value: object, space: str | None) -> Step:
    if not isinstance(value, list) or len(value) != 2:  # noqa: PLR2004 - two points
        raise _invalid("drag takes [[x, y], [x, y]]")
    return DragStep(_point(value[0], "drag start"), _point(value[1], "drag end"), space)


def _parse_focus(_raw: Mapping[str, Any], value: object, _space: str | None) -> Step:
    if not isinstance(value, str) or not value.startswith("w"):
        raise _invalid("focus takes a window id such as 'w2'")
    return FocusStep(value)


def _parse_wait(_raw: Mapping[str, Any], value: object, _space: str | None) -> Step:
    if isinstance(value, dict):
        _only(value, frozenset({"until", "timeout"}), "wait")
        until = value.get("until")
        timeout = _int(value.get("timeout", MAX_WAIT_MS), "wait.timeout", 0, MAX_WAIT_MS)
        if isinstance(until, dict):
            _only(until, frozenset({"query"}), "wait.until")
            query = until.get("query")
            if not isinstance(query, str) or not 1 <= len(query.strip()) <= MAX_UNTIL_CHARS:
                raise _invalid(f"wait.until.query takes 1..{MAX_UNTIL_CHARS} characters")
            return WaitStep(query=query.strip(), timeout_ms=timeout)
        if not isinstance(until, str):
            raise _invalid('wait.until takes an element id such as e14 or {"query": "Save"}')
        return WaitStep(until=_element_id(until, "wait.until"), timeout_ms=timeout)
    return WaitStep(_int(value, "wait", 0, MAX_WAIT_MS))


_PARSERS: Final[dict[str, Callable[[Mapping[str, Any], object, str | None], Step]]] = {
    "click": _parse_click,
    "type": _parse_type,
    "key": _parse_key,
    "scroll": _parse_scroll,
    "drag": _parse_drag,
    "focus": _parse_focus,
    "wait": _parse_wait,
}


def parse_step(raw: object) -> Step:
    """Validate one ``act`` step strictly (exactly one action key, no unknown keys)."""
    if not isinstance(raw, dict):
        raise _invalid("a step must be an object")
    actions = [key for key in raw if key in _ACTIONS]
    if len(actions) != 1:
        raise _invalid(f"a step needs exactly one of {', '.join(sorted(_ACTIONS))}")
    (action,) = actions
    _only(raw, _EXTRAS[action] | {action}, f"{action} step")
    return _PARSERS[action](raw, raw[action], _opt_str(raw, "in"))


# --------------------------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------------------------


def _class_of(window: WindowSnapshot) -> str:
    name = window.info.wm_class or window.info.wm_instance or "?"
    return sanitize(name, MAX_CLASS_CHARS).replace(" ", "_")


def _text(text: str) -> list[types.ContentBlock]:
    return [types.TextContent(text=text)]


def _image(shot: Screenshot) -> types.ImageContent:
    return types.ImageContent(
        data=base64.b64encode(shot.png).decode("ascii"), mime_type="image/png"
    )


@dataclass(frozen=True, slots=True)
class _Element:
    """An element a step acts on through AT-SPI (default action, or ``into``)."""

    eid: str
    ref: ObjectRef
    insert: bool = False
    """``into``: insert with ``EditableText`` (no key events) instead of typing."""
    focusable: bool = False
    """``into`` without ``insert``: the element has ``Component.GrabFocus``."""


@dataclass(slots=True)
class _Gate:
    """What the policy stage resolved for one step: the window and root points it acts on."""

    window: WindowSnapshot | None = None
    app: AppConfig | None = None
    points: tuple[tuple[int, int], ...] = ()
    element: _Element | None = None


# --------------------------------------------------------------------------------------------
# The application
# --------------------------------------------------------------------------------------------


class App:
    """Tool dispatch, gates, formatting and audit for one worker."""

    def __init__(self, services: Services) -> None:
        self._s = services
        self._stopped = False
        self._lock = asyncio.Lock()
        self._handlers: dict[str, Callable[[Mapping[str, Any]], Awaitable[list[Any]]]] = {
            "status": self._status,
            "windows": self._windows,
            "screenshot": self._screenshot,
            "act": self._act,
            "launch": self._launch,
            "view": self._view,
        }
        self._ids = ElementIds()
        self._frames: dict[int, ObjectRef] = {}
        """Top-level frame of each window's last view, to place its elements."""

    # -- MCP surface -------------------------------------------------------------------

    @staticmethod
    def tools() -> list[types.Tool]:
        """The tool list (``server/schemas.py``)."""
        return [
            types.Tool(name=t["name"], description=t["description"], input_schema=t["inputSchema"])
            for t in TOOLS
        ]

    async def call(self, name: str, arguments: Mapping[str, Any] | None) -> types.CallToolResult:
        """Run one tool call; every failure becomes one ``error ...`` line (never a traceback)."""
        handler = self._handlers.get(name)
        if handler is None:
            line = format_error(_invalid(f"unknown tool {name!r}"))
            return types.CallToolResult(content=_text(line), is_error=True)
        async with self._lock:
            started = self._s.clock()
            result: ErrorCode | None = None
            failed = True
            try:
                content = await handler(arguments or {})
                failed = False
            except _BatchFailed as exc:
                content = exc.content
            except GlasshandError as exc:
                result = exc.code
                content = _text(format_error(exc))
            except Exception:
                _LOG.exception("tool %s failed", name)
                result = ErrorCode.INTERNAL
                content = _text(format_error(GlasshandError(ErrorCode.INTERNAL)))
            if name != "act":  # act audits its call and every step itself
                try:
                    self._audit_tool(name, result, started)
                except OSError:
                    _LOG.exception("audit log write failed")
                    line = format_error(GlasshandError(ErrorCode.INTERNAL))
                    return types.CallToolResult(content=_text(line), is_error=True)
            return types.CallToolResult(content=content, is_error=failed)

    def _audit_tool(self, name: str, result: ErrorCode | None, started: float) -> None:
        """One record for a tool other than ``act``; a policy denial is a ``security`` record."""
        duration = self._ms(started)
        if result in _POLICY_CODES:
            self._s.audit.record_security(
                SecurityEvent.POLICY_DENIAL, name, result=result, duration_ms=duration
            )
        else:
            self._s.audit.record(name, result=result, duration_ms=duration)

    # -- status and windows ------------------------------------------------------------

    async def start_a11y(self) -> None:
        """Join the AT-SPI bus (read only); a missing bus leaves ``a11y: unavailable`` (O6)."""
        if self._s.a11y is not None:
            await self._s.a11y.connect()

    async def stop_a11y(self) -> None:
        """Drop the AT-SPI connections."""
        if self._s.a11y is not None:
            await self._s.a11y.close()

    async def _status(self, args: Mapping[str, Any]) -> list[Any]:
        _only(args, frozenset(), "status")
        layout = self._s.desktop.layout()
        parts = [f"glasshand {__version__}"]
        parts.extend(
            f"{m.id}{'*' if m.primary else ''} {m.width}x{m.height}+{m.x}+{m.y}"
            for m in layout.monitors
        )
        focus = self._s.desktop.focused()
        if focus is None:
            parts.append("focus none")
        elif self._allowed(focus):
            parts.append(f'focus {focus.id} "{_class_of(focus)}" on {focus.monitor} (allowed)')
        else:
            parts.append(f"focus {focus.id} on {focus.monitor} (not allowed)")
        stopped, active = self._flags()
        parts.append(f"stopped: {stopped}")
        parts.append(f"user active: {active}")
        parts.append(self._s.a11y.status_text() if self._s.a11y else "a11y: unavailable")
        parts.extend(f"warning: {sanitize(n, 120)}" for n in self._s.notices)
        return _text(" · ".join(parts))

    def _flags(self) -> tuple[str, str]:
        """``stopped`` and ``user active`` for ``status``; never raises."""
        if self._stopped or stop_requested(self._s.stop_file):
            return "yes", "unknown"
        try:
            state = self._s.guardian.state()
        except JournalError:
            return "unknown (guardian unreachable)", "unknown"
        return ("yes" if state.stopped else "no"), ("yes" if state.user_active else "no")

    async def _windows(self, args: Mapping[str, Any]) -> list[Any]:
        _only(args, frozenset({"all"}), "windows")
        show_all = args.get("all", False)
        if not isinstance(show_all, bool):
            raise _invalid("all must be a boolean")
        lines = self._window_lines(show_all=show_all)
        if not lines:
            return _text("no allowed windows" if not show_all else "no windows")
        return _text("\n".join(lines))

    def _window_lines(self, *, show_all: bool) -> list[str]:
        lines: list[str] = []
        for window in sorted(self._s.desktop.windows(), key=lambda w: (len(w.id), w.id)):
            if self._allowed(window):
                lines.append(self._window_line(window))
            elif show_all:
                lines.append(f"{window.id}{'*' if window.active else ''} [not allowed]")
        return lines

    def _window_line(self, window: WindowSnapshot) -> str:
        """``w2* gedit "notes.txt - gedit" m1 200,120 900x700`` (allowed windows only)."""
        title = sanitize(self._s.desktop.title(window) or "", MAX_TITLE_CHARS)
        g = window.geometry
        return (
            f'{window.id}{"*" if window.active else ""} {_class_of(window)} "{title}" '
            f"{window.monitor} {g.x},{g.y} {g.width}x{g.height}"
        )

    # -- screenshot --------------------------------------------------------------------

    async def _screenshot(self, args: Mapping[str, Any]) -> list[Any]:
        _only(args, frozenset({"monitor", "window", "region", "in", "max_side", "gray"}), "args")
        region = args.get("region")
        if region is not None and (
            not isinstance(region, list)
            or len(region) != 4  # noqa: PLR2004 - [x, y, w, h]
            or not all(_is_int(v) for v in region)
        ):
            raise _invalid("region must be [x, y, w, h] with integers")
        gray = args.get("gray", False)
        if not isinstance(gray, bool):
            raise _invalid("gray must be a boolean")
        max_side = _int(args.get("max_side", DEFAULT_MAX_SIDE), "max_side", 256, 1568)
        monitor, window, space = (
            _opt_str(args, "monitor"),
            _opt_str(args, "window"),
            _opt_str(args, "in"),
        )
        self._check_stopped()
        await self._check_unlocked()
        self._s.limiter.acquire(LimitKind.SCREENSHOT)
        shot = self._s.screenshots.capture(
            monitor=monitor,
            window=window,
            region=region,
            in_screenshot=space,
            max_side=max_side,
            gray=gray,
        )
        return [_image(shot), types.TextContent(text=shot.meta.summary)]

    # -- view --------------------------------------------------------------------------

    async def _view(self, args: Mapping[str, Any]) -> list[Any]:
        _only(args, frozenset({"window", "root", "max_nodes", "query", "offset"}), "view")
        window_id, query = _opt_str(args, "window"), _opt_str(args, "query")
        root = _opt_str(args, "root")
        if root is not None:
            _element_id(root, "root")
        max_nodes = _int(
            args.get("max_nodes", a11y_view.DEFAULT_MAX_NODES),
            "max_nodes",
            1,
            a11y_view.MAX_NODES_LIMIT,
        )
        offset = _int(args.get("offset", 0), "offset", 0, MAX_OFFSET)
        self._check_stopped()
        await self._check_unlocked()
        self._s.limiter.acquire(LimitKind.VIEW)
        text = await self._render_view(window_id, root, max_nodes, query, offset)
        return _text(text)

    async def _render_view(
        self,
        window_id: str | None,
        root: str | None,
        max_nodes: int,
        query: str | None,
        offset: int,
    ) -> str:
        """The view of an allowed, non-sensitive window; the fallback text without AT-SPI.

        The tree of any other window is never read.
        """
        window = self._view_window(window_id)
        title = self._s.desktop.title(window) or ""
        read = self._s.read_tree
        if read is not None:
            try:
                tree = await read(window, title or None)
            except GlasshandError as exc:
                if exc.code not in _A11Y_DOWN:
                    raise
            else:
                if tree.root is not None:
                    self._frames[window.xid] = tree.root.ref
                return a11y_view.render(
                    tree,
                    self._ids,
                    max_nodes=max_nodes,
                    root=root,
                    query=query,
                    offset=offset,
                    window_line=a11y_view.window_header(window.id, _class_of(window), title),
                )
        shown = sanitize(title, MAX_TITLE_CHARS)
        lines = [a11y_view.HEADER, *self._window_lines(show_all=False)]
        lines.append(f'view {window.id} "{shown}": accessibility unavailable; use screenshot')
        return "\n".join(lines)

    def _view_window(self, window_id: str | None) -> WindowSnapshot:
        desktop = self._s.desktop
        if window_id is None:
            window = desktop.focused()
            if window is None:
                raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, "no window has the focus")
        else:
            window = next((w for w in desktop.windows() if w.id == window_id), None)
            if window is None:
                raise GlasshandError(ErrorCode.STALE_ID, f"window {window_id} no longer exists")
        if not self._allowed(window):
            raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, f"{window.id} is not allowed")
        if is_sensitive_window(window.info):
            raise GlasshandError(ErrorCode.PASSWORD_FIELD, f"{window.id} is a sensitive window")
        return window

    # -- launch ------------------------------------------------------------------------

    async def _launch(self, args: Mapping[str, Any]) -> list[Any]:
        _only(args, frozenset({"app"}), "launch")
        name = args.get("app")
        if not isinstance(name, str):
            raise _invalid("app must be a string")
        app = next((a for a in self._s.config.apps if a.name == name), None)
        if app is None:
            raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, f"{name!r} is not in the allowlist")
        await self._check_live()
        self._s.limiter.acquire(LimitKind.LAUNCH)
        known = {w.xid for w in self._s.desktop.windows()}
        self._s.launcher.start(app)
        deadline = self._s.clock() + self._s.config.limits.launch_timeout_s
        while True:
            for window in self._s.desktop.windows():
                if window.xid not in known and check_window(window.info, (app,)).allowed:
                    return _text(self._window_line(window))
            if self._s.clock() >= deadline:
                timeout = self._s.config.limits.launch_timeout_s
                msg = f"no window of {app.name} appeared within {timeout:g} s"
                raise GlasshandError(ErrorCode.TIMEOUT, msg)
            self._s.sleep(LAUNCH_POLL_S)

    # -- act ---------------------------------------------------------------------------

    async def _act(self, args: Mapping[str, Any]) -> list[Any]:
        started = self._s.clock()
        try:
            content, failure = await self._run_batch(args)
        except GlasshandError as exc:
            self._audit_call(exc.code, started)
            raise
        self._audit_call(failure, started)
        if failure is not None:
            raise _BatchFailed(content)
        return content

    def _audit_call(self, result: ErrorCode | None, started: float) -> None:
        try:
            self._s.audit.record("act", result=result, duration_ms=self._ms(started))
        except OSError:
            _LOG.exception("audit log write failed")

    async def _run_batch(self, args: Mapping[str, Any]) -> tuple[list[Any], ErrorCode | None]:
        _only(args, frozenset({"steps", "return", "settle_ms"}), "act")
        raw_steps = args.get("steps")
        if not isinstance(raw_steps, list):
            raise _invalid("steps must be a list")
        check_batch_size(len(raw_steps), self._s.config.limits.steps_per_batch)
        mode = args.get("return", "changes")
        if mode not in _RETURN_MODES:
            raise _invalid("return must be changes, none, view or screenshot")
        settle_ms = _int(args.get("settle_ms", DEFAULT_SETTLE_MS), "settle_ms", 0, MAX_SETTLE_MS)
        total = len(raw_steps)
        steps: list[Step] = []
        for index, raw in enumerate(raw_steps):
            try:
                step = parse_step(raw)
                steps.append(step)
            except GlasshandError as exc:
                return _text(f"{format_error(exc, step=(index + 1, total))} · done: 0"), exc.code

        batch = _Batch(self, steps, mode == "changes", self._s.clock() + self._act_budget())
        error = await batch.run()
        done = batch.done
        if error is None:
            head = f"ok {done}/{total}"
        else:
            head = f"{format_error(error, step=(done + 1, total))} · done: {done}"
        content: list[Any] = []
        if done and mode != "none":
            self._s.sleep(settle_ms / 1000)
        if batch.before is not None and done:
            head += await self._changes_text(batch)
        if mode == "screenshot" and done:
            try:
                self._s.limiter.acquire(LimitKind.SCREENSHOT)
                shot = self._s.screenshots.capture()
            except GlasshandError as exc:
                head += f" · screenshot: {format_error(exc)}"
            else:
                content.append(_image(shot))
                head += f" · {shot.meta.summary}"
        if mode == "view" and done:
            head += await self._append_view(content)
        content.insert(0, types.TextContent(text=head))
        return content, (None if error is None else error.code)

    async def _changes_text(self, batch: "_Batch") -> str:
        """The change text after the batch: the phase-2 summary, or the tree diff (§3.5).

        With a usable before/after pair of the focused window the diff lines follow the first
        line (the region part is dropped: the tree says more for fewer tokens); a window the
        focus moved to is listed whole. Anything else keeps the phase-2 text.
        """
        assert batch.before is not None  # noqa: S101 - callers check; narrows the type
        after = self._snapshot(batch.monitor)
        summary = summarize(batch.before, after)
        lines = await self._tree_changes(batch)
        if not lines:
            return f" · {summary}"
        summary = summarize(batch.before, replace(after, thumbnail=None))
        head = "" if summary == NO_CHANGE else f" · {summary}"
        return head + "\n" + "\n".join(lines)

    async def _tree_changes(self, batch: "_Batch") -> list[str]:
        current = await self._read_focused_tree(self._s.config.limits.view_timeout_s)
        if current is None:
            return []
        window, tree = current
        base = None
        if window.xid == batch.before_xid:
            base = batch.before_tree
            if base is None or base.partial or tree.partial:
                return []
        try:
            return a11y_diff(base, tree, self._ids)
        except GlasshandError:
            _LOG.exception("tree diff failed")
            return []

    async def _read_focused_tree(self, timeout: float) -> tuple[WindowSnapshot, A11yTree] | None:
        """The focused window's tree, or ``None`` if it is not readable (never raises)."""
        read = self._s.read_tree
        if read is None:
            return None
        try:
            window = self._view_window(None)
            title = self._s.desktop.title(window)
            tree = await asyncio.wait_for(read(window, title or None), timeout)
        except (GlasshandError, TimeoutError):
            return None
        if tree.root is None:
            return None
        self._frames[window.xid] = tree.root.ref
        return window, tree

    async def _append_view(self, content: list[Any]) -> str:
        """Add the focused window's view to ``content``; the head note if it cannot be made."""
        try:
            self._s.limiter.acquire(LimitKind.VIEW)
            text = await self._render_view(None, None, a11y_view.DEFAULT_MAX_NODES, None, 0)
        except GlasshandError as exc:
            return f" · view: {format_error(exc)}"
        content.append(types.TextContent(text=text))
        return ""

    def _act_budget(self) -> float:
        return self._s.config.limits.act_timeout_s

    # -- gates -------------------------------------------------------------------------

    def _check_stopped(self) -> None:
        """Gate 1 alone (used by ``screenshot``): stop latch, stop file, guardian stop."""
        self._guardian_state()

    async def _check_live(self) -> None:
        """Gates 1-3: not stopped, no user activity, screen unlocked."""
        if self._guardian_state().user_active:
            raise GlasshandError(ErrorCode.USER_ACTIVE, USER_ACTIVE_MESSAGE)
        await self._check_unlocked()

    def _guardian_state(self) -> GuardianState:
        """Raise ``STOPPED`` (and latch it) if any stop source says so; else the state.

        Sources, cheapest first: the local latch, the stop file, the guardian. An unreachable
        guardian counts as a stop (fail closed).
        """
        state: GuardianState | None = None
        if not self._stopped and not stop_requested(self._s.stop_file):
            try:
                state = self._s.guardian.state()
            except JournalError:
                _LOG.exception("guardian unreachable; treating the bridge as stopped")
        if state is None or state.stopped:
            self._stopped = True
            raise GlasshandError(ErrorCode.STOPPED, STOPPED_MESSAGE)
        return state

    def _check_still(self, window: WindowSnapshot) -> bool:
        """Per-character check while typing: gates 1-2, then the focused window, uncovered."""
        if self._guardian_state().user_active:
            raise GlasshandError(ErrorCode.USER_ACTIVE, USER_ACTIVE_MESSAGE)
        return self._s.desktop.active_xid() == window.xid and self._gets_keys(window)

    def _gets_keys(self, window: WindowSnapshot) -> bool:
        """Whether keys sent now reach ``window``, the active one, rather than something else.

        While gnome-shell is modal (polkit and keyring prompts, the run dialog, the overview,
        panel menus) it grabs the keyboard and the pointer; ``_NET_ACTIVE_WINDOW`` may still
        name the application below. Independently of that, some part of the window must be on
        top of the screen: a full-screen locker or prompt that does not grab covers it all.
        """
        desktop = self._s.desktop
        if desktop.input_taken(window):
            return False
        own, g = desktop.top_level_of(window), window.geometry
        layout = desktop.layout()
        for fx, fy in _PROBES:
            x, y = g.x + int(g.width * fx), g.y + int(g.height * fy)
            if layout.classify(x, y) != OFF_SCREEN and desktop.top_level_at(x, y) == own:
                return own is not None
        return False

    async def _check_unlocked(self) -> None:
        if await self._s.screen_locked():
            raise GlasshandError(ErrorCode.SCREEN_LOCKED, "the screen is locked")

    # -- policy helpers ----------------------------------------------------------------

    def _app_of(self, window: WindowSnapshot) -> AppConfig | None:
        return app_for_window(self._s.config, window)

    def _allowed(self, window: WindowSnapshot) -> bool:
        return self._app_of(window) is not None

    def _snapshot(self, monitor: str) -> Snapshot:
        desktop = self._s.desktop
        windows = desktop.windows()
        focus = desktop.focused()
        allowed = focus is not None and self._allowed(focus)
        return Snapshot(
            focus_id=None if focus is None else focus.id,
            wm_class=_class_of(focus) if focus is not None and allowed else None,
            title=desktop.title(focus) if focus is not None and allowed else None,
            window_ids=frozenset(w.id for w in windows),
            thumbnail=self._thumbnail(monitor),
        )

    def _thumbnail(self, monitor: str) -> Thumbnail | None:
        try:
            return self._s.thumbnail(monitor)
        except Exception:  # the summary is best effort; the step already happened
            _LOG.exception("thumbnail capture failed")
            return None

    def _ms(self, started: float) -> int:
        return max(0, math.ceil((self._s.clock() - started) * 1000))


class _BatchFailed(Exception):
    """An ``act`` batch that stopped at an error: its content is already formatted."""

    def __init__(self, content: list[Any]) -> None:
        super().__init__("batch failed")
        self.content = content


class _Batch:
    """One ``act`` batch: runs the steps through the gates, audits each one."""

    def __init__(self, app: App, steps: list[Step], changes: bool, deadline: float) -> None:
        self._app = app
        self._s = app._s
        self._steps = steps
        self._changes = changes
        self._deadline = deadline
        self.done = 0
        self.before: Snapshot | None = None
        self.before_tree: A11yTree | None = None
        self.before_xid: int | None = None
        self.monitor = "m1"

    async def run(self) -> GlasshandError | None:
        for index, step in enumerate(self._steps):
            started = self._s.clock()
            gate = _Gate()
            try:
                if started > self._deadline:
                    raise GlasshandError(ErrorCode.TIMEOUT, "act exceeded its time budget")
                await self._step(step, index == 0, gate)
            except GlasshandError as exc:
                self._audit(step, gate, exc.code, started)
                return exc
            except Exception:
                _LOG.exception("act step failed")
                error = GlasshandError(ErrorCode.INTERNAL)
                self._audit(step, gate, error.code, started)
                return error
            self.done += 1
            try:
                self._audit(step, gate, None, started)
            except OSError:
                _LOG.exception("audit log write failed")
                return GlasshandError(ErrorCode.INTERNAL)
        return None

    def _audit(self, step: Step, gate: _Gate, result: ErrorCode | None, started: float) -> None:
        """One record per step; policy denials at level ``security``. Typed text never kept."""
        audit = self._s.audit
        kind = _STEP_TYPES[type(step)]
        window = gate.window
        target = None if window is None else Target(window=window.id, wm_class=window.info.wm_class)
        duration = self._app._ms(started)
        if result in _POLICY_CODES:
            audit.record_security(
                SecurityEvent.POLICY_DENIAL,
                "act",
                step=kind,
                target=target,
                result=result,
                duration_ms=duration,
            )
        elif isinstance(step, TypeStep):
            audit.record_type("act", step.text, target=target, result=result, duration_ms=duration)
        else:
            audit.record(
                "act",
                step=kind,
                target=target,
                points=[Point(x, y) for x, y in gate.points],
                keys=[step.chord] if isinstance(step, KeyStep) else (),
                result=result,
                duration_ms=duration,
            )

    async def _step(self, step: Step, first: bool, gate: _Gate) -> None:
        app = self._app
        # Gates 1-3.
        await app._check_live()
        if self._changes and self.before is None:
            # Before the policy gate: the read may take seconds, and nothing slow may sit
            # between the checks on the target and the input.
            self._start_changes()
            await self._read_before_tree()
            await app._check_live()
        # Gate 4: policy on the target.
        await self._policy(step, gate)
        # Gate 5: rate limiter.
        limiter = self._s.limiter
        if first:
            limiter.acquire(LimitKind.ACT)
        if isinstance(step, ClickStep):
            limiter.acquire(LimitKind.CLICK, step.count)
        elif isinstance(step, ScrollStep | DragStep):
            limiter.acquire(LimitKind.CLICK)
        elif isinstance(step, TypeStep) and gate.element is not None:
            if gate.element.insert:  # paced like typed text, before anything is inserted
                before = self._s.clock()
                for start in range(0, len(step.text), CHUNK_CHARS):
                    self._pace(min(CHUNK_CHARS, len(step.text) - start))
                if self._s.clock() > before + RECHECK_AFTER_S:
                    # Pacing took seconds: the stop latch, the user, the lock and the
                    # element's classification may all have changed meanwhile.
                    await app._check_live()
                    await self._policy(step, gate)
            elif not gate.element.focusable:
                limiter.acquire(LimitKind.CLICK)  # the focusing click
        # Gate 6: input.
        await self._input(step, gate)

    def _start_changes(self) -> None:
        focus = self._s.desktop.focused()
        layout = self._s.desktop.layout()
        monitor = focus.monitor if focus is not None else OFF_SCREEN
        if monitor == OFF_SCREEN:
            primary = next((m for m in layout.monitors if m.primary), None)
            monitor = primary.id if primary is not None else "m1"
        self.monitor = monitor
        self.before = self._app._snapshot(monitor)

    async def _read_before_tree(self) -> None:
        focus = self._s.desktop.focused()
        self.before_xid = None if focus is None else focus.xid
        timeout = min(self._s.config.limits.view_timeout_s, BEFORE_READ_CAP_S)
        current = await self._app._read_focused_tree(timeout)
        if current is not None:
            self.before_tree = current[1]

    # -- gate 4 ------------------------------------------------------------------------

    async def _policy(self, step: Step, gate: _Gate) -> None:
        if isinstance(step, TypeStep) and step.into is not None:
            await self._policy_into(step.into, gate)
            return
        if isinstance(step, WaitStep) and (step.until or step.query):
            gate.window = self._app._view_window(None)
            if self._s.read_tree is None:
                raise GlasshandError(
                    ErrorCode.A11Y_UNAVAILABLE, "waiting for an element needs AT-SPI"
                )
            return
        if await self._plan_action_click(step, gate):
            return
        if isinstance(step, ClickStep | ScrollStep):
            gate.points = (await self._resolve(step.point, step.space, gate),)
        elif isinstance(step, DragStep):
            start = await self._resolve(step.start, step.space, gate)
            gate.points = (start, await self._resolve(step.end, step.space, gate))
        if gate.points:
            self._pointer_targets(gate)
        elif isinstance(step, TypeStep):
            await self._keyboard_target(gate, navigation=False)
        elif isinstance(step, KeyStep):
            self._check_chord(step.chord)
            await self._keyboard_target(gate, navigation=key_allowed_in_sensitive(step.chord))
        elif isinstance(step, FocusStep):
            window = next((w for w in self._s.desktop.windows() if w.id == step.window), None)
            if window is None:
                raise GlasshandError(ErrorCode.STALE_ID, f"window {step.window} no longer exists")
            gate.window = window
            self._require_allowed(window)

    def _find_element(self, eid: str) -> tuple[WindowSnapshot, ObjectRef]:
        """The allowed window and object behind ``eid`` (``STALE_ID`` if unknown or expired)."""
        ids = self._app._ids
        for window in self._s.desktop.windows():
            if not self._app._allowed(window):
                continue
            with contextlib.suppress(GlasshandError):  # STALE_ID: the id is of another window
                return window, ids.resolve(eid, window.xid)
        raise GlasshandError(ErrorCode.STALE_ID, f"element {eid} no longer exists")

    def _gone(self, eid: str, ref: ObjectRef, exc: GlasshandError) -> GlasshandError:
        """``exc`` unless the object is gone: then the id is dropped and ``STALE_ID`` returned."""
        if exc.code is not ErrorCode.STALE_ID:
            return exc
        self._app._ids.forget(ref)
        return GlasshandError(ErrorCode.STALE_ID, f"element {eid} no longer exists")

    @staticmethod
    def _require_usable(eid: str, facts: ElementFacts) -> None:
        if not facts.showing:
            raise _invalid(f"element {eid} is not visible")
        if not facts.enabled:
            raise _invalid(f"element {eid} is disabled")

    async def _plan_action_click(self, step: Step, gate: _Gate) -> bool:
        """Plain left click on an id: use the element's default action when it has one.

        The window must be allowed and not sensitive, and the element showing and enabled.
        ``False`` leaves the click to the pointer (no default action, other button, count > 1,
        or no element service); right and middle clicks and double clicks always use XTest.
        """
        elements = self._s.elements
        if (
            elements is None
            or not isinstance(step, ClickStep)
            or not isinstance(step.point, str)
            or step.button != _BUTTONS["left"]
            or step.count != 1
        ):
            return False
        eid = step.point
        window, ref = self._find_element(eid)
        gate.window = window
        self._require_allowed(window)
        if is_sensitive_window(window.info):
            raise GlasshandError(ErrorCode.PASSWORD_FIELD, f"{window.id} is a sensitive window")
        try:
            facts = await elements.facts(ref)
        except GlasshandError as exc:
            raise self._gone(eid, ref, exc) from None
        self._require_usable(eid, facts)
        if not facts.has_default_action:
            return False
        gate.element = _Element(eid, ref)
        return True

    async def _policy_into(self, eid: str, gate: _Gate) -> None:
        """``type`` into an element: its window is allowed and the element itself is not sensitive.

        The element is classified from a fresh read of its window's tree (fail closed: a node
        that cannot be found or read is sensitive). Without AT-SPI there is no ``into``:
        ``type_without_a11y`` never applies because ids need AT-SPI.
        """
        window, ref = self._find_element(eid)
        gate.window = window
        gate.app = self._require_allowed(window)
        read, elements = self._s.read_tree, self._s.elements
        if read is None or elements is None:
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "element ids need AT-SPI")
        tree = await read(window, self._s.desktop.title(window) or None)
        found = find_node(tree, ref)
        node, ancestors = found if found is not None else (None, ())
        patterns = self._s.config.policy.extra_sensitive_patterns
        verdict = classify(node, ancestors, window.info, patterns)
        if verdict.sensitive or node is None:
            reason = verdict.reason or "unknown"
            raise GlasshandError(
                ErrorCode.PASSWORD_FIELD, f"element {eid} is sensitive or unknown ({reason})"
            )
        facts = facts_of(node)
        self._require_usable(eid, facts)
        gate.element = _Element(eid, ref, insert=facts.can_insert, focusable=facts.can_grab_focus)

    async def _resolve(
        self, target: PointerTarget, space: str | None, gate: _Gate
    ) -> tuple[int, int]:
        """A target as a root point; the pointer-target checks then run on it unchanged."""
        if isinstance(target, str):
            return await self._element_centre(target, gate)
        return self._s.screenshots.to_root(space, target[0], target[1])

    async def _placement(
        self, window: WindowSnapshot, read: ExtentsReader
    ) -> tuple[bool, tuple[int, int]]:
        """How to place elements of ``window``: ``(read window-relative extents, offset)``.

        Screen extents are used only when the window's frame is where X has the window;
        otherwise (GTK4) window-relative ones plus the window's own origin.
        """
        if on_screen(await self._frame(window, read, False), window.rects):
            return False, (0, 0)
        frame = await self._frame(window, read, True)
        return True, window_offset(frame, window.geometry, window.gtk_extents)

    async def _frame(
        self, window: WindowSnapshot, read: ExtentsReader, relative: bool
    ) -> Extents | None:
        """Extents of the frame seen in the window's last view; ``None`` if unknown or gone."""
        ref = self._app._frames.get(window.xid)
        if ref is None:
            return None
        try:
            return await read(ref, relative)
        except GlasshandError as exc:
            if exc.code is not ErrorCode.STALE_ID:
                raise
            return None

    async def _element_centre(self, eid: str, gate: _Gate) -> tuple[int, int]:
        """The centre, in root coordinates, of element ``eid`` as it is right now.

        The id is looked up in the allowed windows only (ids are scoped to the window they were
        last seen in), then the element is asked once for its current extents.
        """
        ids = self._app._ids
        window, ref = self._find_element(eid)
        read = self._s.read_extents
        if read is None:
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "element ids need AT-SPI")
        relative, (dx, dy) = await self._placement(window, read)
        try:
            extents = await read(ref, relative)
        except GlasshandError as exc:
            if exc.code is not ErrorCode.STALE_ID:
                raise
            ids.forget(ref)
            raise GlasshandError(ErrorCode.STALE_ID, f"element {eid} no longer exists") from None
        if extents is None or extents[2] <= 0 or extents[3] <= 0:
            raise _invalid(f"element {eid} is not visible")
        x, y, width, height = extents
        centre = (x + dx + width // 2, y + dy + height // 2)
        if not _contains(window, *centre):
            raise _invalid(f"element {eid} is outside {window.id}")
        gate.window = gate.window or window
        return centre

    def _pointer_targets(self, gate: _Gate) -> None:
        """Every point must be on a monitor, on top of an allowed window that is not sensitive."""
        layout = self._s.desktop.layout()
        for x, y in gate.points:
            if layout.classify(x, y) == OFF_SCREEN:
                raise GlasshandError(ErrorCode.OFF_SCREEN, f"point {x},{y} is not on a monitor")
        desktop = self._s.desktop
        stacked = desktop.windows()
        for x, y in gate.points:
            # Frames count as part of their window: a title bar or close button of another
            # window is that window, never the allowed window underneath.
            window = next(
                (w for w in reversed(stacked) if _contains(w, x, y)),
                None,
            )
            if window is None:
                raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, f"no app window at {x},{y}")
            gate.window = gate.window or window
            self._require_allowed(window)
            if is_sensitive_window(window.info):  # a prompt or shell modal: never clicked
                raise GlasshandError(ErrorCode.PASSWORD_FIELD, f"{window.id} is a sensitive window")
            # What X itself has on top there must be that same window: a menu, notification,
            # tooltip or shell window (override-redirect, not in the client list) may cover it.
            top = desktop.top_level_at(x, y)
            if top is None or top != desktop.top_level_of(window):
                raise GlasshandError(
                    ErrorCode.APP_NOT_ALLOWED, f"another window covers {window.id} at {x},{y}"
                )
            if desktop.input_taken(window):
                raise GlasshandError(
                    ErrorCode.APP_NOT_ALLOWED,
                    f"{window.id} would not get the click: a system dialog or menu is open",
                )

    async def _keyboard_target(self, gate: _Gate, *, navigation: bool) -> None:
        """Keys go to the focused window: allowed, and the focused element not sensitive.

        With AT-SPI the element must classify as not sensitive; every doubt counts as sensitive
        (a11y/sensitive.py). Without AT-SPI only ``type_without_a11y`` apps may be typed into.
        The refusal names a reason code, never the field's text.
        """
        window = self._s.desktop.focused()
        if window is None:
            raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, "no window has the focus")
        gate.window = window
        app = gate.app = self._require_allowed(window)
        if navigation:
            return
        if is_sensitive_window(window.info):
            raise GlasshandError(ErrorCode.PASSWORD_FIELD, f"{window.id} is a sensitive window")
        await self._check_element(window, app)

    async def _check_element(self, window: WindowSnapshot, app: AppConfig, typed: int = 0) -> None:
        """Refuse unless the focused element of ``window`` may be typed into right now.

        ``typed`` (characters already sent in this step) goes into the message, never the text.
        """
        classify = self._s.classify_focus
        verdict = None if classify is None else await classify(window)
        if verdict is not None:
            if verdict.sensitive:
                done = f"; {typed} characters typed" if typed else ""
                raise GlasshandError(
                    ErrorCode.PASSWORD_FIELD,
                    f"the focused field of {window.id} is sensitive ({verdict.reason}){done}",
                )
        elif not app.type_without_a11y:
            raise GlasshandError(
                ErrorCode.A11Y_UNAVAILABLE,
                f"cannot classify the focused field of {app.name} without AT-SPI; "
                "typing needs type_without_a11y in the config",
            )
        if not self._app._gets_keys(window):
            raise GlasshandError(
                ErrorCode.APP_NOT_ALLOWED,
                f"{window.id} would not get the keys: a system dialog or menu is open",
            )

    def _require_allowed(self, window: WindowSnapshot) -> AppConfig:
        app = self._app._app_of(window)
        if app is None:
            raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, f"{window.id} is not allowed")
        return app

    def _check_chord(self, chord: str) -> None:
        try:
            parse_chord(chord)
            forbidden = is_forbidden(
                chord,
                self._s.config.policy.extra_forbidden_chords,
                self._s.config.hotkeys.stop,
            )
        except ChordError as exc:
            raise _invalid(f"bad chord: {exc}") from None
        if forbidden:
            raise GlasshandError(ErrorCode.FORBIDDEN_KEY, f"{sanitize(chord, 40)} is forbidden")

    # -- gate 6 ------------------------------------------------------------------------

    async def _input(self, step: Step, gate: _Gate) -> None:
        if isinstance(step, ClickStep) and gate.element is not None:
            await self._do_action(gate.element)
        elif isinstance(step, ClickStep):
            (x, y), *_ = gate.points
            self._s.pointer.click(x, y, step.button, step.count)
        elif isinstance(step, ScrollStep):
            (x, y), *_ = gate.points
            self._s.pointer.scroll(x, y, step.direction, step.amount)
        elif isinstance(step, DragStep):
            start, end = gate.points
            self._s.pointer.drag(start, end)
        elif isinstance(step, TypeStep) and gate.element is not None:
            await self._type_into(step.text, gate, gate.element)
        elif isinstance(step, TypeStep):
            await self._type(step.text, gate)
        elif isinstance(step, KeyStep):
            self._s.keyboard.press_chord(step.chord)
        elif isinstance(step, FocusStep):
            self._s.desktop.activate(step.window)
        elif step.until or step.query:
            await self._wait_until(step)
        else:
            self._wait(step.ms / 1000)

    def _elements(self) -> Elements:
        elements = self._s.elements
        assert elements is not None  # noqa: S101 - checked by the policy stage
        return elements

    async def _do_action(self, target: _Element) -> None:
        try:
            done = await self._elements().do_default_action(target.ref)
        except GlasshandError as exc:
            raise self._gone(target.eid, target.ref, exc) from None
        if not done:
            raise GlasshandError(
                ErrorCode.A11Y_UNAVAILABLE,
                f"element {target.eid} did not accept its default action",
            )

    async def _type_into(self, text: str, gate: _Gate, target: _Element) -> None:
        """Insert with ``EditableText`` (no key events), or focus the element and type.

        The keyboard path keeps every check of a plain ``type``: the window must hold the focus
        and the focused element is classified again before each chunk.
        """
        window = gate.window
        assert window is not None  # noqa: S101 - set by the policy stage
        try:
            if target.insert:
                await self._elements().insert_text(target.ref, text)
                return
            self._s.keyboard.check_text(text)  # UNMAPPABLE_CHAR before the element is touched
            if target.focusable:
                if not await self._elements().grab_focus(target.ref):
                    raise GlasshandError(
                        ErrorCode.FOCUS_CHANGED, f"element {target.eid} did not take the focus"
                    )
            else:
                gate.points = (await self._element_centre(target.eid, gate),)
                self._pointer_targets(gate)
                self._s.pointer.click(*gate.points[0])
        except GlasshandError as exc:
            raise self._gone(target.eid, target.ref, exc) from None
        focused = self._s.desktop.focused()
        if focused is None or focused.xid != window.xid:
            raise GlasshandError(ErrorCode.FOCUS_CHANGED, f"{window.id} does not have the focus")
        await self._type(text, gate)

    async def _wait_until(self, step: WaitStep) -> None:
        """Poll the focused window's tree (reads at least ``WAIT_POLL_S`` apart) until it shows
        the element or a node matching the query; ``TIMEOUT`` when ``timeout_ms`` has passed."""
        timeout_s = (step.timeout_ms or 0) / 1000
        deadline = self._s.clock() + timeout_s
        while True:
            budget = max(deadline - self._s.clock(), MIN_POLL_READ_S)
            if await self._poll(step, budget):
                return
            if self._s.clock() + WAIT_POLL_S >= deadline:
                what = step.until or f"query {sanitize(step.query or '', 40)!r}"
                raise GlasshandError(
                    ErrorCode.TIMEOUT, f"{what} did not appear within {step.timeout_ms} ms"
                )
            self._wait(WAIT_POLL_S)

    async def _poll(self, step: WaitStep, budget_s: float) -> bool:
        """One bounded read of the focused window; stop and policy are checked each time."""
        self._app._guardian_state()
        window = self._app._view_window(None)
        read = self._s.read_tree
        assert read is not None  # noqa: S101 - checked by the policy stage
        try:
            tree = await asyncio.wait_for(
                read(window, self._s.desktop.title(window) or None), budget_s
            )
        except TimeoutError:
            return False
        except GlasshandError as exc:
            if exc.code is ErrorCode.TIMEOUT:
                return False
            raise
        if step.until is not None:
            return element_showing(tree, self._app._ids.resolve(step.until))
        return query_shown(tree, step.query or "")

    async def _type(self, text: str, gate: _Gate) -> None:
        """Type in chunks, re-classifying the focused element before every one.

        An application can move the focus inside the same window while text is typed (an OTP
        box that advances, a field that tabs on Enter, a page script), which the per-character
        X focus check cannot see. A sensitive or unknown verdict stops at the chunk boundary.
        """
        window, app = gate.window, gate.app
        assert window is not None  # noqa: S101 - set by the policy stage
        assert app is not None  # noqa: S101 - set by the policy stage
        self._s.keyboard.check_text(text)  # UNMAPPABLE_CHAR before any key goes down
        for start in range(0, len(text), CHUNK_CHARS):
            await self._check_element(window, app, start)
            self._s.keyboard.type_text(
                text[start : start + CHUNK_CHARS],
                lambda: self._app._check_still(window),
                before_chunk=self._pace,
            )

    def _pace(self, chars: int) -> None:
        """Typing pacer: wait for the limiter's tokens (bounded), then let the chunk go."""
        while True:
            try:
                self._s.limiter.acquire(LimitKind.TYPE, chars)
            except GlasshandError as exc:
                wait_s = (exc.retry_after_ms or 0) / 1000
                if exc.retry_after_ms is None or wait_s > MAX_PACING_WAIT_S:
                    raise
                self._wait(wait_s)
            else:
                return

    def _wait(self, seconds: float) -> None:
        if self._s.clock() + seconds > self._deadline:
            raise GlasshandError(ErrorCode.TIMEOUT, "act exceeded its time budget")
        self._s.sleep(seconds)


def _contains(window: WindowSnapshot, x: int, y: int) -> bool:
    g = window.outer
    return g.x <= x < g.x + g.width and g.y <= y < g.y + g.height


# --------------------------------------------------------------------------------------------
# MCP server
# --------------------------------------------------------------------------------------------


def build_server(app: App) -> Server[Any]:
    """The low-level MCP server for ``app`` (no OpenTelemetry middleware)."""

    async def list_tools(
        _ctx: Any, _params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=app.tools())

    async def call_tool(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        return await app.call(params.name, params.arguments)

    server: Server[Any] = Server(
        "glasshand", version=__version__, on_list_tools=list_tools, on_call_tool=call_tool
    )
    server.middleware.clear()
    return server


async def serve_stdio(app: App) -> None:
    """Serve ``app`` over this process's stdin/stdout until the client closes stdin."""
    server = build_server(app)
    await app.start_a11y()
    try:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())
    finally:
        await app.stop_a11y()
