"""Screenshots: capture, masking, downscale and screenshot-space coordinates (DESIGN.md §2, §3.4).

A capture grabs a root rectangle (a monitor, a window or a region), fills the dead zones and
every non-allowed window black, downscales and returns a PNG. Each capture gets an id ``s<n>``
that remembers origin, source size and scale, so the agent's coordinates in screenshot space map
back to root pixels (``Screenshots.to_root``) without any arithmetic on its side.

Masking choices (THREAT_MODEL.md §5.4-5.6):

* Masking happens on the full-resolution pixels, before the downscale, so no detail of a masked
  window survives in the output.
* The grab is the composited screen. A non-allowed window is masked over its whole rectangle,
  even where an allowed window is stacked above it: stacking order is not consulted, which is
  safer (a stale or wrong stacking order can only over-mask) at the price of hiding a little
  of an allowed window sometimes.
* Windows are listed before *and* after the grab and both sets are masked, so a window that
  moves during the grab is still covered. Minimised or off-desktop windows are masked at their
  last geometry too; that only over-masks.
* The mask covers the window's whole frame (``WindowSnapshot.outer``: title bar and borders
  included), because a title can leak content. A capture of an *allowed* window still crops
  to its client rectangle.
"""

from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from io import BytesIO
from typing import Final, Protocol

from PIL import Image, ImageChops, ImageDraw, ImageFont

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry, RawImage
from glasshand.x11.monitors import OFF_SCREEN, Monitor, MonitorLayout
from glasshand.x11.windows import WindowSnapshot

DEFAULT_MAX_SIDE: Final = 1024
MIN_MAX_SIDE: Final = 256
MAX_MAX_SIDE: Final = 1568
KEEP_SCREENSHOTS: Final = 8
MASK_LABEL: Final = "[not allowed]"
_LABEL_SIZE: Final = 24
_LABEL_INSET: Final = 4
_BLACK: Final = (0, 0, 0)
_WHITE: Final = (255, 255, 255)


class ImageSource(Protocol):
    """What capture needs from the X facade (``XConnection`` satisfies it)."""

    def root_image(self, x: int, y: int, width: int, height: int) -> RawImage: ...


@dataclass(frozen=True, slots=True)
class ScreenshotMeta:
    """Where a screenshot came from; enough to map its coordinates back to the root."""

    id: str
    monitor: str
    origin_x: int
    origin_y: int
    src_width: int
    src_height: int
    width: int
    height: int

    @property
    def scale(self) -> float:
        """Output size over source size (1.0 when not downscaled)."""
        return self.width / self.src_width

    @property
    def summary(self) -> str:
        """The text line of DESIGN.md §3.4, e.g. ``s4 m1 1024x576 scale=0.4 from 0,0 2560x1440``."""
        return (
            f"{self.id} {self.monitor} {self.width}x{self.height} scale={round(self.scale, 3):g}"
            f" from {self.origin_x},{self.origin_y} {self.src_width}x{self.src_height}"
        )


@dataclass(frozen=True, slots=True)
class Screenshot:
    """A finished capture: its metadata and the PNG bytes."""

    meta: ScreenshotMeta
    png: bytes


def _invalid(message: str) -> GlasshandError:
    return GlasshandError(ErrorCode.INVALID_ARGS, message)


def _intersect(a: Geometry, b: Geometry) -> Geometry | None:
    left, top = max(a.x, b.x), max(a.y, b.y)
    right = min(a.x + a.width, b.x + b.width)
    bottom = min(a.y + a.height, b.y + b.height)
    if right <= left or bottom <= top:
        return None
    return Geometry(left, top, right - left, bottom - top)


def _root_rect(layout: MonitorLayout) -> Geometry:
    return Geometry(0, 0, layout.root_width, layout.root_height)


def _monitor_rect(monitor: Monitor) -> Geometry:
    return Geometry(monitor.x, monitor.y, monitor.width, monitor.height)


def _fill_dead_zones(img: Image.Image, area: Geometry, layout: MonitorLayout) -> None:
    """Paint the parts of ``area`` that are on no monitor black."""
    rects = [_intersect(area, _monitor_rect(m)) for m in layout.monitors]
    covering = [r for r in rects if r is not None]
    if any(r == area for r in covering):
        return
    live = Image.new("L", img.size, 0)
    draw = ImageDraw.Draw(live)
    for r in covering:
        x, y = r.x - area.x, r.y - area.y
        draw.rectangle((x, y, x + r.width - 1, y + r.height - 1), fill=255)
    img.paste(Image.new("RGB", img.size, _BLACK), mask=ImageChops.invert(live))


def _mask_window(img: Image.Image, area: Geometry, rect: Geometry) -> None:
    """Fill ``rect`` (a window's frame, root coordinates) black inside ``img`` and label it."""
    clipped = _intersect(area, rect)
    if clipped is None:
        return
    tile = Image.new("RGB", (clipped.width, clipped.height), _BLACK)
    ImageDraw.Draw(tile).text(
        (_LABEL_INSET, _LABEL_INSET),
        MASK_LABEL,
        fill=_WHITE,
        font=ImageFont.load_default(size=_LABEL_SIZE),
    )
    img.paste(tile, (clipped.x - area.x, clipped.y - area.y))


def _downscale(img: Image.Image, max_side: int) -> Image.Image:
    """Shrink so the longest side is at most ``max_side``; never enlarge."""
    longest = max(img.size)
    if longest <= max_side:
        return img
    factor = max_side / longest
    size = (max(1, round(img.width * factor)), max(1, round(img.height * factor)))
    return img.resize(size, Image.Resampling.LANCZOS)


@dataclass(frozen=True, slots=True)
class _Request:
    monitor: str | None
    window: str | None
    region: Sequence[int] | None
    in_screenshot: str | None


class Screenshots:
    """Takes screenshots and remembers the last ``KEEP_SCREENSHOTS`` for coordinate mapping.

    ``layout`` and ``windows`` are called on every capture (they must reflect the current
    state); ``focused`` returns the focused window or ``None``; ``allow`` is the caller's allow
    decision for one window (this module never reads configuration).
    """

    def __init__(
        self,
        source: ImageSource,
        layout: Callable[[], MonitorLayout],
        windows: Callable[[MonitorLayout], Sequence[WindowSnapshot]],
        focused: Callable[[MonitorLayout], WindowSnapshot | None],
        allow: Callable[[WindowSnapshot], bool],
    ) -> None:
        self._source = source
        self._layout = layout
        self._windows = windows
        self._focused = focused
        self._allow = allow
        self._metas: OrderedDict[str, ScreenshotMeta] = OrderedDict()
        self._next = 1

    # -- coordinate mapping ----------------------------------------------------------

    def meta(self, screenshot_id: str | None = None) -> ScreenshotMeta:
        """The metadata of ``screenshot_id`` (default: the latest); ``STALE_ID`` if unknown.

        Looking an id up marks it as recently used.
        """
        if screenshot_id is None:
            if not self._metas:
                raise GlasshandError(ErrorCode.STALE_ID, "no screenshot has been taken yet")
            screenshot_id = next(reversed(self._metas))
        found = self._metas.get(screenshot_id)
        if found is None:
            raise GlasshandError(ErrorCode.STALE_ID, f"screenshot {screenshot_id} is gone")
        self._metas.move_to_end(screenshot_id)
        return found

    def to_root(self, screenshot_id: str | None, x: float, y: float) -> tuple[int, int]:
        """Map the point (``x``, ``y``) of a screenshot to root pixels (rounded to nearest)."""
        meta = self.meta(screenshot_id)
        return (
            meta.origin_x + round(x * meta.src_width / meta.width),
            meta.origin_y + round(y * meta.src_height / meta.height),
        )

    # -- capture ---------------------------------------------------------------------

    def capture(  # noqa: PLR0913 - keyword-only mirror of the screenshot tool parameters
        self,
        *,
        monitor: str | None = None,
        window: str | None = None,
        region: Sequence[int] | None = None,
        in_screenshot: str | None = None,
        max_side: int = DEFAULT_MAX_SIDE,
        gray: bool = False,
    ) -> Screenshot:
        """Take a screenshot of a monitor, a window or a region (at most one of the three).

        With none given, the monitor of the focused window, else the primary one. ``region``
        is ``[x, y, w, h]`` in root pixels, or in the space of ``in_screenshot`` when given.
        """
        if sum(arg is not None for arg in (monitor, window, region)) > 1:
            raise _invalid("give at most one of monitor, window and region")
        if in_screenshot is not None and region is None:
            raise _invalid("'in' only applies to a region")
        if not MIN_MAX_SIDE <= max_side <= MAX_MAX_SIDE:
            raise _invalid(f"max_side must be {MIN_MAX_SIDE}..{MAX_MAX_SIDE}")
        layout = self._layout()
        before = self._windows(layout)
        request = _Request(monitor, window, region, in_screenshot)
        label, area = self._target(layout, before, request)
        raw = self._source.root_image(area.x, area.y, area.width, area.height)
        img = Image.frombytes("RGB", (raw.width, raw.height), raw.rgb)
        _fill_dead_zones(img, area, layout)
        for snap in (*before, *self._windows(layout)):
            if not self._allow(snap):
                _mask_window(img, area, snap.outer)
        out = _downscale(img, max_side)
        return self._finish(out.convert("L") if gray else out, label, area)

    def _target(
        self,
        layout: MonitorLayout,
        windows: Sequence[WindowSnapshot],
        request: _Request,
    ) -> tuple[str, Geometry]:
        monitor, window, region = request.monitor, request.window, request.region
        in_screenshot = request.in_screenshot
        if window is not None:
            snap = next((w for w in windows if w.id == window), None)
            if snap is None:
                raise GlasshandError(ErrorCode.STALE_ID, f"window {window} no longer exists")
            if not self._allow(snap):
                raise GlasshandError(ErrorCode.APP_NOT_ALLOWED, f"window {window} is not allowed")
            clipped = _intersect(snap.geometry, _root_rect(layout))
            if clipped is None:
                raise GlasshandError(ErrorCode.OFF_SCREEN, f"window {window} is off the screen")
            return layout.monitor_of_rect(clipped), clipped
        if region is not None:
            area = self._region(region, in_screenshot)
            if _intersect(area, _root_rect(layout)) != area:
                raise _invalid("region is outside the screen")
            return layout.monitor_of_rect(area), area
        if monitor is not None:
            chosen = layout.by_id(monitor)
            if chosen is None:
                raise _invalid(f"unknown monitor {monitor}")
        else:
            focus = self._focused(layout)
            chosen = layout.by_id(focus.monitor) if focus is not None else None
            if chosen is None:
                chosen = next((m for m in layout.monitors if m.primary), None)
            if chosen is None:
                raise _invalid("no monitor available")
        return chosen.id, _monitor_rect(chosen)

    def _region(self, region: Sequence[int], in_screenshot: str | None) -> Geometry:
        if len(region) != 4:  # noqa: PLR2004 - [x, y, w, h]
            raise _invalid("region must be [x, y, w, h]")
        x, y, w, h = region
        if w <= 0 or h <= 0:
            raise _invalid("region width and height must be positive")
        if in_screenshot is None:
            return Geometry(x, y, w, h)
        x0, y0 = self.to_root(in_screenshot, x, y)
        x1, y1 = self.to_root(in_screenshot, x + w, y + h)
        return Geometry(x0, y0, x1 - x0, y1 - y0)

    def _finish(self, out: Image.Image, label: str, area: Geometry) -> Screenshot:
        buffer = BytesIO()
        out.save(buffer, format="PNG")
        meta = ScreenshotMeta(
            id=f"s{self._next}",
            monitor=label if label != OFF_SCREEN else "root",
            origin_x=area.x,
            origin_y=area.y,
            src_width=area.width,
            src_height=area.height,
            width=out.width,
            height=out.height,
        )
        self._next += 1
        self._metas[meta.id] = meta
        while len(self._metas) > KEEP_SCREENSHOTS:
            self._metas.popitem(last=False)
        return Screenshot(meta, buffer.getvalue())
