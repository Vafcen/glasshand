"""Phase-2 change summary: what an ``act`` step appends (DESIGN.md §3.5).

Pure module: no X, no I/O. The caller builds a ``Snapshot`` before and after the step, and
``summarize`` returns the compact change text, parts joined by `` · ``::

    focus w3 gedit "notes.txt - gedit" · title "*notes.txt" · opened w5 · region 210,140 880x40

Thumbnails must be masked by the caller: the pixels of windows the allowlist rejects are painted
a constant colour before downscaling, so they never register as changes. Both thumbnails of a pair
are downscaled with the same origin and scale; if they are not, the whole later thumbnail counts as
changed. Titles are untrusted text (THREAT_MODEL.md §5.6): they are sanitised, truncated and quoted,
and a title of a non-allowed window is never put in a ``Snapshot`` (``title`` is ``None``).
"""

import math
import unicodedata
from dataclasses import dataclass

from PIL import Image, ImageChops

PIXEL_THRESHOLD = 24
"""Per-pixel grayscale difference (0-255) above which a pixel counts as changed (noise floor)."""

MAX_TITLE_CHARS = 40
MAX_CLASS_CHARS = 24
MAX_LISTED_IDS = 5
"""Window ids listed per opened/closed part; the rest is summarised as ``+N``."""

NO_CHANGE = "no visible change"


@dataclass(frozen=True, slots=True)
class Thumbnail:
    """A small grayscale (mode ``L``) picture of the active monitor, already masked.

    ``origin`` is the root-coordinate position of the thumbnail's top-left pixel and ``scale`` the
    number of root pixels per thumbnail pixel.
    """

    image: Image.Image
    origin: tuple[int, int]
    scale: float


@dataclass(frozen=True, slots=True)
class Snapshot:
    """What the summary needs to know about the desktop at one moment."""

    focus_id: str | None
    wm_class: str | None
    title: str | None
    """The focused window's title, or ``None`` if it is not allowed or unreadable."""
    window_ids: frozenset[str]
    thumbnail: Thumbnail | None = None


def sanitize(text: str, limit: int) -> str:
    """Make untrusted text safe for one line: no control characters, no quotes, bounded length."""
    cleaned = "".join(
        " "
        if unicodedata.category(ch)[0] == "C" or unicodedata.category(ch) in {"Zl", "Zp"}
        else ch
        for ch in text
    )
    cleaned = " ".join(cleaned.replace('"', "'").split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1].rstrip() + "…"
    return cleaned


def _quote_title(title: str) -> str:
    return f'"{sanitize(title, MAX_TITLE_CHARS)}"'


def _window_class(wm_class: str) -> str:
    return sanitize(wm_class, MAX_CLASS_CHARS).replace(" ", "_")


def _id_key(window_id: str) -> tuple[int, str]:
    return (len(window_id), window_id)


def _id_list(ids: frozenset[str]) -> str:
    ordered = sorted((sanitize(i, 8) for i in ids), key=_id_key)
    shown = ",".join(ordered[:MAX_LISTED_IDS])
    extra = len(ordered) - MAX_LISTED_IDS
    return f"{shown} +{extra}" if extra > 0 else shown


def changed_region(before: Thumbnail, after: Thumbnail) -> tuple[int, int, int, int] | None:
    """Bounding box ``(x, y, w, h)`` in root coordinates of the changed pixels, or ``None``."""
    if (
        before.image.size != after.image.size
        or before.origin != after.origin
        or before.scale != after.scale
    ):
        left, top, right, bottom = 0, 0, after.image.width, after.image.height
    else:
        diff = ImageChops.difference(before.image, after.image)
        mask = diff.point(lambda v: 255 if v > PIXEL_THRESHOLD else 0)
        box = mask.getbbox()
        if box is None:
            return None
        left, top, right, bottom = box
    x = after.origin[0] + math.floor(left * after.scale)
    y = after.origin[1] + math.floor(top * after.scale)
    w = max(1, math.ceil((right - left) * after.scale))
    h = max(1, math.ceil((bottom - top) * after.scale))
    return (x, y, w, h)


def _focus_parts(before: Snapshot, after: Snapshot) -> list[str]:
    if after.focus_id != before.focus_id:
        if after.focus_id is None:
            return ["focus none"]
        text = f"focus {sanitize(after.focus_id, 8)}"
        if after.wm_class:
            text += f" {_window_class(after.wm_class)}"
        if after.title is not None:
            text += f" {_quote_title(after.title)}"
        return [text]
    if after.title is not None and after.title != before.title:
        return [f"title {_quote_title(after.title)}"]
    return []


def summarize(before: Snapshot, after: Snapshot) -> str:
    """The change text for one step (or batch), or ``no visible change``."""
    parts = _focus_parts(before, after)
    opened = after.window_ids - before.window_ids
    closed = before.window_ids - after.window_ids
    if opened:
        parts.append(f"opened {_id_list(opened)}")
    if closed:
        parts.append(f"closed {_id_list(closed)}")
    if before.thumbnail is not None and after.thumbnail is not None:
        region = changed_region(before.thumbnail, after.thumbnail)
        if region is not None:
            parts.append("region {},{} {}x{}".format(*region))
    return " · ".join(parts) if parts else NO_CHANGE
