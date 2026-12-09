"""Current screen extents of one element, for ``act`` steps that target an element id.

``read_extents`` is the bounded re-read behind ``{"click": "e12"}`` (DESIGN.md §3.5): the extents
printed or cached by an earlier view may be stale, so right before the pointer moves the element
is asked again for its state and its extents in root (screen) coordinates. Two read-only calls,
each bounded by the bus's per-call timeout. The pointer-target checks of ``act`` run afterwards,
unchanged, on the point this yields.
"""

from glasshand.a11y.ids import ObjectRef
from glasshand.a11y.tree import _ACCESSIBLE, _COMPONENT, _SCREEN_COORDS, TreeBus, _decode_states
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry

type Extents = tuple[int, int, int, int]
"""``(x, y, width, height)`` in root coordinates."""

_SHOWING = "showing"
_RECT_LEN = 4
_TOLERANCE_PX = 4


def _close(a: int, b: int) -> bool:
    return abs(a - b) <= _TOLERANCE_PX


def window_offset(frame: Extents | None, window: Geometry, outer: Geometry) -> tuple[int, int]:
    """What to add to an element's extents to get root coordinates.

    GTK4 on X11 reports screen extents relative to the window. The top-level frame's extents
    tell which case this is: the same position as the window's client or frame rectangle gives
    ``(0, 0)``; the same size at another position gives the offset between the two origins.
    Unknown extents, or a size that matches neither rectangle, are ``INVALID_ARGS``: the
    position is never guessed.
    """
    if frame is not None and frame[2] > 0 and frame[3] > 0:
        fx, fy, fw, fh = frame
        for rect in (window, outer):
            if _close(fw, rect.width) and _close(fh, rect.height):
                if _close(fx, rect.x) and _close(fy, rect.y):
                    return (0, 0)
                return (rect.x - fx, rect.y - fy)
    raise GlasshandError(
        ErrorCode.INVALID_ARGS,
        "cannot place elements of this window on the screen; click by coordinates",
    )


async def read_extents(bus: TreeBus, ref: ObjectRef) -> Extents | None:
    """The element's current extents, or ``None`` if it is not showing or has no usable extents.

    ``STALE_ID`` when the object is gone, ``TIMEOUT`` / ``A11Y_UNAVAILABLE`` when the bus does
    not answer (the caller reports those as they are).
    """
    dest, path = ref
    states = _decode_states((await bus.call(dest, path, _ACCESSIBLE, "GetState"))[0])
    if _SHOWING not in states:
        return None
    try:
        body = await bus.call(dest, path, _COMPONENT, "GetExtents", "u", [_SCREEN_COORDS])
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
