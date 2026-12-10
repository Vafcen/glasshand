"""Read the accessibility tree of one window, read-only and bounded (DESIGN.md §3.3, §6, §7).

``read_tree`` maps an X11 window to its AT-SPI top-level frame (the application whose process is
the window's X-Resource PID, then the frame whose extents match the window) and reads the
subtree below it into frozen ``A11yNode`` values. Everything goes through ``A11yBus.call`` (no
setter, ``NO_AUTOSTART``, per-call timeout) and only applications listed by
``A11yBus.applications`` are considered, so gnome-shell is never touched. References to other
bus names (embedded or foreign accessibles) are never followed.

Reads are bounded: a node cap and a total time budget. When either runs out the result is what
was read so far with ``partial=True``; a partial read never raises. Text and values are read only
for showing nodes that are editable or focused, and never for a password node (role
``password text`` or a state of that name): its content is not requested at all (THREAT_MODEL.md
§5.4). The names of a field's ``LABELLED_BY`` labels become its name (or join its description), so
a field that only a sibling label identifies is recognised, as a secret too.

The bulk path is ``org.a11y.atspi.Cache.GetItems`` (one call for the whole application); an
application without a cache is walked breadth-first with per-node calls.
"""

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from glasshand.a11y.bus import AppRef
from glasshand.a11y.ids import ObjectRef
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import is_sensitive_label
from glasshand.x11.connection import Geometry
from glasshand.x11.windows import WindowSnapshot

_LOG = logging.getLogger(__name__)


DEFAULT_MAX_NODES = 2000
DEFAULT_VIEW_TIMEOUT_S = 5.0
MAX_VALUE_CHARS = 200
"""Text and value strings are cut to this length when read."""

_CONCURRENCY = 16
"""Calls in flight at once; the per-call and total budgets still apply to each."""
_MATCH_TOLERANCE_PX = 4
_MAX_FRAME_CANDIDATES = 64
_FRAME_ROLES = frozenset({"frame", "dialog", "window", "application"})
"""Roles of a top-level child of the application root. GTK4 gives ``GtkApplicationWindow`` the
``application`` role (GTK_ACCESSIBLE_ROLE_APPLICATION); only direct children of the app root are
probed, so this cannot pick up the app root itself."""

_PASSWORD = "password text"  # noqa: S105 - AT-SPI role/state name, not a password
_SHOWING = "showing"
_EDITABLE = "editable"
_FOCUSED = "focused"

_ATSPI_PREFIX = "org.a11y.atspi."
_ACCESSIBLE = "org.a11y.atspi.Accessible"
_COMPONENT = "org.a11y.atspi.Component"
_TEXT = "org.a11y.atspi.Text"
_LABELLED_BY = 2
"""``ATSPI_RELATION_LABELLED_BY``."""
_MAX_LABELS = 4
"""Labels read per field."""
_VALUE = "org.a11y.atspi.Value"
_CACHE = "org.a11y.atspi.Cache"
_CACHE_PATH = "/org/a11y/atspi/cache"
_PROPERTIES = "org.freedesktop.DBus.Properties"
_DAEMON = "org.freedesktop.DBus"
_DAEMON_PATH = "/org/freedesktop/DBus"
_SCREEN_COORDS = 0

# AT-SPI Role enum order (atspi-constants.h), with libatspi's role names.
_ROLE_NAMES: tuple[str, ...] = (
    "invalid", "accelerator label", "alert", "animation", "arrow", "calendar", "canvas",
    "check box", "check menu item", "color chooser", "column header", "combo box",
    "date editor", "desktop icon", "desktop frame", "dial", "dialog", "directory pane",
    "drawing area", "file chooser", "filler", "focus traversable", "font chooser", "frame",
    "glass pane", "html container", "icon", "image", "internal frame", "label",
    "layered pane", "list", "list item", "menu", "menu bar", "menu item", "option pane",
    "page tab", "page tab list", "panel", "password text", "popup menu", "progress bar",
    "push button", "radio button", "radio menu item", "root pane", "row header",
    "scroll bar", "scroll pane", "separator", "slider", "spin button", "split pane",
    "status bar", "table", "table cell", "table column header", "table row header",
    "tearoff menu item", "terminal", "text", "toggle button", "tool bar", "tool tip", "tree",
    "tree table", "unknown", "viewport", "window", "extended", "header", "footer",
    "paragraph", "ruler", "application", "autocomplete", "editbar", "embedded", "entry",
    "chart", "caption", "document frame", "heading", "page", "section", "redundant object",
    "form", "link", "input method window", "table row", "tree item", "document spreadsheet",
    "document presentation", "document text", "document web", "document email", "comment",
    "list box", "grouping", "image map", "notification", "info bar", "level bar",
    "title bar", "block quote", "audio", "video", "definition", "article", "landmark", "log",
    "marquee", "math", "rating", "timer", "static", "math fraction", "math root",
    "subscript", "superscript", "description list", "description term", "description value",
    "footnote", "content deletion", "content insertion", "mark", "suggestion",
    "push button menu",
)  # fmt: skip

# AT-SPI StateType enum order; GetState/cache bitfields are two uint32 words.
_STATE_NAMES: tuple[str, ...] = (
    "invalid", "active", "armed", "busy", "checked", "collapsed", "defunct", "editable",
    "enabled", "expandable", "expanded", "focusable", "focused", "has tooltip", "horizontal",
    "iconified", "modal", "multi line", "multiselectable", "opaque", "pressed", "resizable",
    "selectable", "selected", "sensitive", "showing", "single line", "stale", "transient",
    "vertical", "visible", "manages descendants", "indeterminate", "required", "truncated",
    "animated", "invalid entry", "supports autocompletion", "selectable text", "is default",
    "visited", "checkable", "has popup", "read only",
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class A11yNode:
    """One accessible. ``children`` holds only the children that were read.

    ``child_count`` is what the application reported, so ``len(children) < child_count`` means
    some were skipped (not showing, cap, budget). ``value`` is the text of an editable or
    focused text node, or the current value of a Value node, cut to ``MAX_VALUE_CHARS``; it is
    always ``None`` for password nodes. ``interfaces`` are short names (``"Text"``, ``"Value"``).
    """

    ref: ObjectRef
    role: str
    name: str
    description: str
    states: frozenset[str]
    interfaces: frozenset[str]
    extents: tuple[int, int, int, int] | None
    value: str | None
    child_count: int
    children: tuple["A11yNode", ...]


@dataclass(frozen=True, slots=True)
class A11yTree:
    """The result of one read. ``root`` is ``None`` when the frame could not be read in time."""

    window_xid: int
    app: ObjectRef
    root: A11yNode | None
    partial: bool
    node_count: int


class TreeBus(Protocol):
    """The slice of ``A11yBus`` used here (a fake in unit tests)."""

    async def call(  # noqa: PLR0913, PLR0917 - mirrors A11yBus.call
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]: ...

    async def applications(self) -> list[AppRef]: ...


class _OutOfBudget(Exception):
    """The total budget ran out or a call timed out; the read stops with what it has."""


@dataclass(slots=True)
class _Raw:
    ref: ObjectRef
    role: str
    name: str
    description: str
    states: frozenset[str]
    interfaces: frozenset[str]
    child_count: int
    kids: list[ObjectRef] = field(default_factory=list)
    extents: tuple[int, int, int, int] | None = None
    value: str | None = None


class _Reader:
    """Budgeted, concurrency-limited access to the bus for one read."""

    def __init__(
        self,
        bus: TreeBus,
        deadline: float,
        clock: Callable[[], float],
        secret_labels: Sequence[str] = (),
    ) -> None:
        self._bus = bus
        self.secret_labels = secret_labels
        """Configured ``extra_sensitive_patterns``: fields so named are never read."""
        self._deadline = deadline
        self._clock = clock
        self._sem = asyncio.Semaphore(_CONCURRENCY)
        self.exhausted = False

    def remaining(self) -> float:
        """Seconds left in the total budget (never negative)."""
        return max(self._deadline - self._clock(), 0.0)

    async def call(  # noqa: PLR0913, PLR0917 - mirrors A11yBus.call
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        """One call within the remaining budget; ``_OutOfBudget`` when it is spent."""
        async with self._sem:
            remaining = self._deadline - self._clock()
            if self.exhausted or remaining <= 0:
                self.exhausted = True
                raise _OutOfBudget
            try:
                return await asyncio.wait_for(
                    self._bus.call(dest, path, iface, member, signature, body), remaining
                )
            except TimeoutError:
                self.exhausted = True
                raise _OutOfBudget from None
            except GlasshandError as exc:
                if exc.code is ErrorCode.TIMEOUT:
                    self.exhausted = True
                    raise _OutOfBudget from None
                raise


async def read_tree(  # noqa: PLR0913 - one read: window, title, and the two budgets and a clock
    bus: TreeBus,
    window: WindowSnapshot,
    *,
    title: str | None = None,
    max_nodes: int = DEFAULT_MAX_NODES,
    view_timeout_s: float = DEFAULT_VIEW_TIMEOUT_S,
    secret_labels: Sequence[str] = (),
    clock: Callable[[], float] = time.monotonic,
) -> A11yTree:
    """Read the accessibility tree of ``window``.

    ``title`` (the window title, when the caller may know it) only breaks ties between frames
    whose extents match equally well. ``secret_labels`` (the configured sensitive patterns) name
    more fields whose text must not be read.

    ``A11Y_UNAVAILABLE`` when the window's process is not on
    the bus or no frame matches; ``TIMEOUT`` when the budget ran out before the application was
    identified. Once the frame is found, running out of budget or nodes gives ``partial=True``.
    """
    reader = _Reader(bus, clock() + view_timeout_s, clock, secret_labels)
    app = await _find_app(bus, reader, window)
    app_ref: ObjectRef = (app.bus_name, app.path)
    frame = await _find_frame(reader, app, window, title)
    if frame is None:
        return A11yTree(window.xid, app_ref, None, True, 0)
    raws, partial = await _read_subtree(reader, app, frame, max(max_nodes, 1))
    if not raws:  # the frame itself could not be read in time
        return A11yTree(window.xid, app_ref, None, True, 0)
    partial = partial or reader.exhausted
    root = _build(raws)
    return A11yTree(window.xid, app_ref, root, partial, len(raws))


async def _find_app(bus: TreeBus, reader: _Reader, window: WindowSnapshot) -> AppRef:
    pid = window.info.xres_pid
    if pid is None:
        raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the window has no known process")
    try:
        apps = await asyncio.wait_for(bus.applications(), reader.remaining())
    except TimeoutError:
        raise GlasshandError(ErrorCode.TIMEOUT, "listing applications timed out") from None
    matches = await asyncio.gather(*(_app_has_pid(reader, app, pid) for app in apps))
    for app, is_match in zip(apps, matches, strict=True):
        if is_match:
            return app
    if reader.exhausted:
        raise GlasshandError(ErrorCode.TIMEOUT, "the view budget ran out")
    raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the window's application is not on the bus")


async def _app_has_pid(reader: _Reader, app: AppRef, pid: int) -> bool:
    try:
        body = await reader.call(
            _DAEMON,
            _DAEMON_PATH,
            _DAEMON,
            "GetConnectionUnixProcessID",
            "s",
            [app.bus_name],
        )
    except (_OutOfBudget, GlasshandError):
        return False
    return bool(body) and body[0] == pid


async def _find_frame(
    reader: _Reader, app: AppRef, window: WindowSnapshot, title: str | None
) -> ObjectRef | None:
    """The app's top-level frame for ``window``; ``None`` when the budget ran out first."""
    try:
        body = await reader.call(app.bus_name, app.path, _ACCESSIBLE, "GetChildren")
    except _OutOfBudget:
        return None
    except GlasshandError:
        raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the application has no frames") from None
    refs = _same_bus_refs(body, app.bus_name)[:_MAX_FRAME_CANDIDATES]
    probes = await asyncio.gather(*(_probe_frame(reader, ref) for ref in refs))
    if reader.exhausted:
        return None
    frames = [(ref, rect) for ref, is_frame, rect in probes if is_frame]
    candidates = [(ref, rect) for ref, rect in frames if rect is not None]
    chosen = _match_geometry(candidates, window)
    if not chosen and len(frames) == 1:
        # Safe: the application is already tied to the window by the X-Resource PID (the X
        # server derives it from the socket), so its only top-level frame is this window even
        # when a toolkit reports extents that disagree (client-side decorations, odd origins).
        chosen = [frames[0][0]]
    if len(chosen) > 1 and title is not None:
        chosen = await _match_title(reader, chosen, title)
    if len(chosen) != 1:
        raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "no single frame matches the window")
    return chosen[0]


async def _probe_frame(
    reader: _Reader, ref: ObjectRef
) -> tuple[ObjectRef, bool, tuple[int, int, int, int] | None]:
    """``(ref, is a frame-like top level, its screen extents when readable)``."""
    try:
        role = await _read_role(reader, ref)
    except (_OutOfBudget, GlasshandError):
        return ref, False, None
    if role not in _FRAME_ROLES:
        return ref, False, None
    try:
        return ref, True, await _read_extents(reader, ref)
    except (_OutOfBudget, GlasshandError):
        return ref, True, None


def _match_geometry(
    candidates: list[tuple[ObjectRef, tuple[int, int, int, int]]], window: WindowSnapshot
) -> list[ObjectRef]:
    """Frames of the window's size, narrowed to those at its position when any are.

    Some toolkits report toplevel positions relative to themselves, so a size-only match is
    accepted when no candidate also matches the position. The client rectangle and the
    decorated frame are both acceptable, and so is the client rectangle without the invisible
    shadow margins of a client-side-decorated (GTK) window, ``_GTK_FRAME_EXTENTS``.
    """
    wanted = list(window.rects)
    if window.gtk_extents is not None:
        left, right, top, bottom = window.gtk_extents
        g = window.geometry
        wanted.append(
            Geometry(
                g.x + left,
                g.y + top,
                max(g.width - left - right, 0),
                max(g.height - top - bottom, 0),
            )
        )
    sized = [
        (ref, rect)
        for ref, rect in candidates
        if any(_close(rect[2], g.width) and _close(rect[3], g.height) for g in wanted)
    ]
    placed = [
        ref
        for ref, rect in sized
        if any(_close(rect[0], g.x) and _close(rect[1], g.y) for g in wanted)
    ]
    return placed or [ref for ref, _ in sized]


def _close(a: int, b: int) -> bool:
    return abs(a - b) <= _MATCH_TOLERANCE_PX


async def _match_title(reader: _Reader, refs: list[ObjectRef], title: str) -> list[ObjectRef]:
    async def name_of(ref: ObjectRef) -> str | None:
        try:
            return _text(
                await reader.call(ref[0], ref[1], _PROPERTIES, "Get", "ss", [_ACCESSIBLE, "Name"])
            )
        except (_OutOfBudget, GlasshandError):
            return None

    names = await asyncio.gather(*(name_of(ref) for ref in refs))
    same = [ref for ref, name in zip(refs, names, strict=True) if name == title]
    return same or refs


async def _read_subtree(
    reader: _Reader, app: AppRef, frame: ObjectRef, cap: int
) -> tuple[dict[ObjectRef, _Raw], bool]:
    """Raw nodes in breadth-first order (``dict`` keeps it) and whether the read is partial."""
    items = await _read_cache(reader, app)
    if items is not None and frame in items and _cache_is_complete(items, frame):
        raws, partial = _bfs_from_cache(items, frame, cap)
    else:
        raws, partial = await _walk(reader, frame, cap)
    await asyncio.gather(*(_enrich(reader, raw) for raw in raws.values()))
    return raws, partial


async def _read_cache(reader: _Reader, app: AppRef) -> dict[ObjectRef, _Raw] | None:
    """All of the application's cached items, or ``None`` (no cache, malformed, out of budget)."""
    try:
        body = await reader.call(app.bus_name, _CACHE_PATH, _CACHE, "GetItems")
    except (_OutOfBudget, GlasshandError):
        return None
    if not body or not isinstance(body[0], list):
        return None
    items: dict[ObjectRef, _Raw] = {}
    order: dict[ObjectRef, int] = {}
    parents: dict[ObjectRef, ObjectRef] = {}
    for entry in body[0]:
        parsed = _parse_cache_item(entry, app.bus_name)
        if parsed is None:
            return None
        raw, parent, index = parsed
        items[raw.ref] = raw
        order[raw.ref] = index
        parents[raw.ref] = parent
    by_parent: dict[ObjectRef, list[ObjectRef]] = {}
    for ref, parent in parents.items():
        by_parent.setdefault(parent, []).append(ref)
    for parent, kids in by_parent.items():
        if parent in items:
            items[parent].kids = sorted(kids, key=lambda kid: order[kid])
    return items


def _parse_cache_item(entry: Any, bus_name: str) -> tuple[_Raw, ObjectRef, int] | None:
    """``((so)(so)(so)iiassusau)``: ref, app, parent, index, child count, interfaces, name, role,
    description, states. ``None`` for anything malformed or on another bus name."""
    try:
        ref = _as_ref(entry[0])
        parent = _as_ref(entry[2])
        index, child_count, ifaces, name, role, desc, state_words = entry[3:10]
        if ref is None or parent is None or ref[0] != bus_name:
            return None
        if not (isinstance(index, int) and isinstance(child_count, int)):
            return None
        if not (isinstance(name, str) and isinstance(desc, str) and isinstance(role, int)):
            return None
        raw = _Raw(
            ref,
            _role_name(role),
            name,
            desc,
            _decode_states(state_words),
            _short_interfaces(ifaces),
            child_count,
        )
    except (IndexError, TypeError, ValueError):
        return None
    return raw, parent, index


def _cache_is_complete(items: dict[ObjectRef, _Raw], frame: ObjectRef) -> bool:
    """Whether the cache holds every child of every node the read would descend into.

    GTK4 fills its cache lazily: an object appears there only once it has been exported, so a
    container may report seven children while the cache holds one. Trusting such a cache would
    silently drop most of the window (password entries included), so the walk is used instead.
    """
    queue = deque([frame])
    seen = {frame}
    while queue:
        raw = items[queue.popleft()]
        if not _descends(raw, frame):
            continue
        if len(raw.kids) != raw.child_count or any(kid not in items for kid in raw.kids):
            return False
        fresh = [kid for kid in raw.kids if kid not in seen]
        seen.update(fresh)
        queue.extend(fresh)
    return True


def _bfs_from_cache(
    items: dict[ObjectRef, _Raw], frame: ObjectRef, cap: int
) -> tuple[dict[ObjectRef, _Raw], bool]:
    raws: dict[ObjectRef, _Raw] = {}
    queue = deque([frame])
    seen = {frame}
    while queue:
        if len(raws) >= cap:
            return raws, True
        raw = items[queue.popleft()]
        raws[raw.ref] = raw
        kids = [kid for kid in raw.kids if kid not in seen] if _descends(raw, frame) else []
        seen.update(kids)
        queue.extend(kids)
        raw.kids = kids
    return raws, False


def _descends(raw: _Raw, frame: ObjectRef) -> bool:
    """Children are read for the frame and for showing nodes only (cheap to know up front)."""
    return raw.ref == frame or _SHOWING in raw.states


async def _walk(reader: _Reader, frame: ObjectRef, cap: int) -> tuple[dict[ObjectRef, _Raw], bool]:
    """Breadth-first walk with per-node calls, one level at a time."""
    raws: dict[ObjectRef, _Raw] = {}
    level = [frame]
    seen = {frame}
    while level:
        room = cap - len(raws)
        take, over_cap = level[:room], len(level) > room
        results = await asyncio.gather(*(_read_node(reader, ref, frame) for ref in take))
        next_level: list[ObjectRef] = []
        for raw in results:
            if raw is None:
                continue
            raws[raw.ref] = raw
            fresh = [kid for kid in raw.kids if kid not in seen]
            seen.update(fresh)
            raw.kids = fresh
            next_level.extend(fresh)
        if over_cap or reader.exhausted:
            return raws, True
        level = next_level
    return raws, False


async def _read_node(reader: _Reader, ref: ObjectRef, frame: ObjectRef) -> _Raw | None:
    """One node via per-node calls; ``None`` when it is gone or the budget ran out."""
    dest, path = ref
    try:
        role = await _read_role(reader, ref)
        states = _decode_states((await reader.call(dest, path, _ACCESSIBLE, "GetState"))[0])
        ifaces = _short_interfaces((await reader.call(dest, path, _ACCESSIBLE, "GetInterfaces"))[0])
        props = (await reader.call(dest, path, _PROPERTIES, "GetAll", "s", [_ACCESSIBLE]))[0]
        raw = _Raw(
            ref,
            role,
            _prop_str(props, "Name"),
            _prop_str(props, "Description"),
            states,
            ifaces,
            _prop_int(props, "ChildCount"),
        )
        if raw.child_count > 0 and _descends(raw, frame):
            children = await reader.call(dest, path, _ACCESSIBLE, "GetChildren")
            raw.kids = _same_bus_refs(children, dest)
    except _OutOfBudget:
        return None
    except (GlasshandError, IndexError, TypeError):
        _LOG.debug("accessible %s is gone or unreadable", ref)
        return None
    return raw


async def _enrich(reader: _Reader, raw: _Raw) -> None:
    """Screen extents and, for editable or focused nodes, the text or value (never passwords)."""
    if _SHOWING not in raw.states:
        return
    if "Component" in raw.interfaces:
        with contextlib.suppress(_OutOfBudget, GlasshandError):
            raw.extents = await _read_extents(reader, raw.ref)
    if _PASSWORD in (raw.role, *raw.states):
        return
    if _EDITABLE not in raw.states and _FOCUSED not in raw.states:
        return
    await _add_labels(reader, raw)
    if any(is_sensitive_label(text, reader.secret_labels) for text in (raw.name, raw.description)):
        return  # defence in depth: a secret field that does not say so by role (GTK4 did not)
    try:
        if "Text" in raw.interfaces:
            body = await reader.call(
                raw.ref[0], raw.ref[1], _TEXT, "GetText", "ii", [0, MAX_VALUE_CHARS]
            )
            raw.value = _text(body)[:MAX_VALUE_CHARS]
        elif "Value" in raw.interfaces:
            body = await reader.call(
                raw.ref[0], raw.ref[1], _PROPERTIES, "Get", "ss", [_VALUE, "CurrentValue"]
            )
            raw.value = str(getattr(body[0], "value", body[0]))[:MAX_VALUE_CHARS]
    except (_OutOfBudget, GlasshandError, IndexError):
        pass


async def _add_labels(reader: _Reader, raw: _Raw) -> None:
    """Fold the names of the labels of ``raw`` into its name, or its description if it has one."""
    try:
        body = await reader.call(raw.ref[0], raw.ref[1], _ACCESSIBLE, "GetRelationSet")
        names = [
            _text(
                await reader.call(ref[0], ref[1], _PROPERTIES, "Get", "ss", [_ACCESSIBLE, "Name"])
            )
            for ref in _labels_of(body, raw.ref[0])
        ]
    except (_OutOfBudget, GlasshandError):
        return
    label = " ".join(name.strip() for name in names if name.strip())
    if not raw.name.strip():
        raw.name = label
    elif label not in raw.name:
        raw.description = f"{raw.description} {label}".strip()


def _labels_of(body: list[Any], bus_name: str) -> list[ObjectRef]:
    """The ``LABELLED_BY`` targets of a ``GetRelationSet`` reply, ``a(ua(so))``, on this bus."""
    if not body or not isinstance(body[0], list):
        return []
    refs: list[ObjectRef] = []
    for entry in body[0]:
        if isinstance(entry, list | tuple) and len(entry) == 2 and entry[0] == _LABELLED_BY:  # noqa: PLR2004
            refs.extend(_same_bus_refs([entry[1]], bus_name))
    return refs[:_MAX_LABELS]


async def _read_extents(reader: _Reader, ref: ObjectRef) -> tuple[int, int, int, int] | None:
    body = await reader.call(ref[0], ref[1], _COMPONENT, "GetExtents", "u", [_SCREEN_COORDS])
    rect = body[0] if body else None
    if isinstance(rect, list | tuple) and len(rect) == 4 and all(isinstance(v, int) for v in rect):  # noqa: PLR2004
        return (rect[0], rect[1], rect[2], rect[3])
    return None


def _build(raws: dict[ObjectRef, _Raw]) -> A11yNode:
    """Frozen nodes from the raw ones, children first (iterative: depth is not bounded)."""
    built: dict[ObjectRef, A11yNode] = {}
    for raw in reversed(raws.values()):
        built[raw.ref] = A11yNode(
            ref=raw.ref,
            role=raw.role,
            name=raw.name,
            description=raw.description,
            states=raw.states,
            interfaces=raw.interfaces,
            extents=raw.extents,
            value=raw.value,
            child_count=raw.child_count,
            children=tuple(built[kid] for kid in raw.kids if kid in built),
        )
    return built[next(iter(raws))]


def _same_bus_refs(body: list[Any], bus_name: str) -> list[ObjectRef]:
    """``a(so)`` entries on ``bus_name``; foreign bus names and malformed entries are dropped."""
    if not body or not isinstance(body[0], list):
        return []
    refs = (_as_ref(item) for item in body[0])
    return [ref for ref in refs if ref is not None and ref[0] == bus_name]


def _as_ref(item: Any) -> ObjectRef | None:
    if (
        isinstance(item, list | tuple)
        and len(item) == 2  # noqa: PLR2004 - a (bus name, path) pair
        and isinstance(item[0], str)
        and isinstance(item[1], str)
    ):
        return (item[0], item[1])
    return None


async def _read_role(reader: _Reader, ref: ObjectRef) -> str:
    """The AT-SPI role by number, mapped through the same table as the cache.

    ``GetRoleName`` is not used: GTK4 answers it with its own role names ("text box",
    "generic"), so the password role would never be recognised by name.
    """
    body = await reader.call(ref[0], ref[1], _ACCESSIBLE, "GetRole")
    number = body[0] if body else None
    return _role_name(number) if isinstance(number, int) else "unknown"


def _role_name(number: int) -> str:
    return _ROLE_NAMES[number] if 0 <= number < len(_ROLE_NAMES) else "unknown"


def _decode_states(words: Any) -> frozenset[str]:
    """Two uint32 words, bit ``n`` = state ``n``; bits past the known table are ignored."""
    names: set[str] = set()
    for word_index, word in enumerate(words):
        for bit in range(32):
            number = word_index * 32 + bit
            if number < len(_STATE_NAMES) and word >> bit & 1:
                names.add(_STATE_NAMES[number])
    return frozenset(names)


def _short_interfaces(names: Any) -> frozenset[str]:
    return frozenset(name.removeprefix(_ATSPI_PREFIX) for name in names if isinstance(name, str))


def reply_states(body: list[Any]) -> frozenset[str]:
    """The states of a ``GetState`` reply (``au``); ``A11Y_UNAVAILABLE`` if it is anything else.

    An application can answer with an empty or oddly typed body; that must reach the agent as an
    error line, not as an ``IndexError`` or ``TypeError`` from the decoder.
    """
    words = body[0] if body else None
    if not isinstance(words, list | tuple) or not all(
        isinstance(word, int) and not isinstance(word, bool) for word in words
    ):
        raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the application sent an unreadable state")
    return _decode_states(words)


def reply_interfaces(body: list[Any]) -> frozenset[str]:
    """The short interface names of a ``GetInterfaces`` reply (``as``), as ``reply_states``."""
    names = body[0] if body else None
    if not isinstance(names, list | tuple):
        raise GlasshandError(
            ErrorCode.A11Y_UNAVAILABLE, "the application sent unreadable interfaces"
        )
    return _short_interfaces(names)


def _text(body: list[Any]) -> str:
    """The first reply value as a string; a Variant is unwrapped."""
    value = body[0] if body else ""
    value = getattr(value, "value", value)
    return value if isinstance(value, str) else ""


def _prop_str(props: Any, key: str) -> str:
    value = getattr(props.get(key), "value", None)
    return value if isinstance(value, str) else ""


def _prop_int(props: Any, key: str) -> int:
    value = getattr(props.get(key), "value", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0
