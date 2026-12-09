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

type Extents = tuple[int, int, int, int]
"""``(x, y, width, height)`` in root coordinates."""

_SHOWING = "showing"
_RECT_LEN = 4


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
