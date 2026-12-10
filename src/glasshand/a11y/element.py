"""Current extents of one element, for ``act`` steps that target an element id.

``read_extents`` is the bounded re-read behind ``{"click": "e12"}`` (DESIGN.md §3.5): the extents
printed or cached by an earlier view may be stale, so right before the pointer moves the element
is asked again for its state and its extents, in screen coordinates or (GTK4, which cannot give
those) relative to its window. Two read-only calls, each bounded by the per-call timeout. The
pointer-target checks of ``act`` run afterwards, unchanged, on the point this yields.
"""

from collections.abc import Iterable

from glasshand.a11y.ids import ObjectRef
from glasshand.a11y.tree import _ACCESSIBLE, _COMPONENT, _SCREEN_COORDS, TreeBus, _decode_states
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry

type Extents = tuple[int, int, int, int]
"""``(x, y, width, height)``."""

_SHOWING = "showing"
_WINDOW_COORDS = 1
"""``ATSPI_COORD_TYPE_WINDOW``."""
_RECT_LEN = 4
_TOLERANCE_PX = 4


def _close(a: int, b: int) -> bool:
    return abs(a - b) <= _TOLERANCE_PX


def on_screen(frame: Extents | None, rects: Iterable[Geometry]) -> bool:
    """Whether the toolkit reports real screen extents: ``frame`` is one of the window's ``rects``.

    GTK4 answers every screen-extents call with ``(0, 0, width, height)``, so a frame at the
    origin is never taken as proof, even for a window that really is there.
    """
    if frame is None or frame[:2] == (0, 0):
        return False
    return any(
        all(_close(a, b) for a, b in zip(frame, (r.x, r.y, r.width, r.height), strict=True))
        for r in rects
    )


def window_offset(
    frame: Extents | None, window: Geometry, margins: tuple[int, int, int, int] | None
) -> tuple[int, int]:
    """What to add to an element's *window-relative* extents to get root coordinates.

    ``frame`` is the top-level frame's own window-relative extents. Its size must be that of
    the X client window, or of the client window without the invisible shadow ``margins``
    (``_GTK_FRAME_EXTENTS``: left, right, top, bottom) of a client-side-decorated one. Anything
    else is ``INVALID_ARGS``: the position is never guessed.
    """
    rects = [(window.x, window.y, window.width, window.height)]
    if margins is not None:
        left, right, top, bottom = margins
        rects.insert(
            0,
            (
                window.x + left,
                window.y + top,
                window.width - left - right,
                window.height - top - bottom,
            ),
        )
    if frame is not None and frame[2] > 0 and frame[3] > 0:
        for x, y, width, height in rects:
            if _close(frame[2], width) and _close(frame[3], height):
                return (x - frame[0], y - frame[1])
    raise GlasshandError(
        ErrorCode.INVALID_ARGS,
        "cannot place elements of this window on the screen; click by coordinates",
    )


async def read_extents(bus: TreeBus, ref: ObjectRef, relative: bool = False) -> Extents | None:
    """The element's current extents, or ``None`` if it is not showing or has no usable extents.

    Screen coordinates, or with ``relative`` coordinates relative to the top-level window.

    ``STALE_ID`` when the object is gone, ``TIMEOUT`` / ``A11Y_UNAVAILABLE`` when the bus does
    not answer (the caller reports those as they are).
    """
    dest, path = ref
    states = _decode_states((await bus.call(dest, path, _ACCESSIBLE, "GetState"))[0])
    if _SHOWING not in states:
        return None
    try:
        coords = _WINDOW_COORDS if relative else _SCREEN_COORDS
        body = await bus.call(dest, path, _COMPONENT, "GetExtents", "u", [coords])
    except GlasshandError as exc:
        if exc.code is ErrorCode.A11Y_UNAVAILABLE:  # the call failed: no Component interface
            return None
        raise
    rect = body[0] if body else None
    if (
        isinstance(rect, list | tuple)
        and len(rect) == _RECT_LEN
        and all(isinstance(v, int) for v in rect)
    ):
        return (rect[0], rect[1], rect[2], rect[3])
    return None
