"""Unit tests for the phase-2 change summary (pure module)."""

import math
import unicodedata

from hypothesis import given
from hypothesis import strategies as st
from PIL import Image

from glasshand.server.changes import (
    MAX_CLASS_CHARS,
    MAX_TITLE_CHARS,
    NO_CHANGE,
    PIXEL_THRESHOLD,
    Snapshot,
    Thumbnail,
    changed_region,
    sanitize,
    summarize,
)


def thumb(
    size: tuple[int, int] = (256, 144),
    origin: tuple[int, int] = (0, 0),
    scale: float = 7.5,
    paint: tuple[tuple[int, int, int, int], int] | None = None,
) -> Thumbnail:
    img = Image.new("L", size, 100)
    if paint is not None:
        box, value = paint
        img.paste(value, box)
    return Thumbnail(img, origin, scale)


def snap(
    focus: str | None = "w2",
    cls: str | None = "gedit",
    title: str | None = "notes.txt",
    ids: frozenset[str] = frozenset({"w1", "w2"}),
    thumbnail: Thumbnail | None = None,
) -> Snapshot:
    return Snapshot(focus, cls, title, ids, thumbnail)


def tokens(text: str) -> int:
    """Token estimate: ceil(len / 3.5), a pessimistic fit for short English/ASCII with digits."""
    return math.ceil(len(text) / 3.5)


def test_nothing_changed() -> None:
    t = thumb()
    text = summarize(snap(thumbnail=t), snap(thumbnail=thumb()))
    assert text == NO_CHANGE
    assert tokens(text) <= 40


def test_no_thumbnails() -> None:
    assert summarize(snap(), snap()) == NO_CHANGE
    assert summarize(snap(thumbnail=thumb()), snap()) == NO_CHANGE


def test_focus_change_with_title() -> None:
    text = summarize(snap(), snap(focus="w3", title="Save As"))
    assert text == 'focus w3 gedit "Save As"'
    assert tokens(text) <= 40


def test_focus_change_hidden_title_and_no_class() -> None:
    assert summarize(snap(), snap(focus="w3", cls=None, title=None)) == "focus w3"


def test_focus_lost() -> None:
    assert summarize(snap(), snap(focus=None, cls=None, title=None)) == "focus none"


def test_title_change() -> None:
    assert summarize(snap(), snap(title="*notes.txt")) == 'title "*notes.txt"'


def test_title_unchanged_or_hidden_not_reported() -> None:
    assert summarize(snap(), snap()) == NO_CHANGE
    assert summarize(snap(), snap(title=None)) == NO_CHANGE


def test_text_typed_small_region() -> None:
    before = snap(thumbnail=thumb())
    after = snap(
        title="*notes.txt",
        thumbnail=thumb(paint=((28, 18, 40, 20), 250)),
    )
    text = summarize(before, after)
    assert text.startswith('title "*notes.txt" · region ')
    assert tokens(text) <= 40


def test_window_opened() -> None:
    before = snap()
    after = snap(
        focus="w3",
        title="Open File",
        ids=frozenset({"w1", "w2", "w3"}),
    )
    text = summarize(before, after)
    assert text == 'focus w3 gedit "Open File" · opened w3'
    assert tokens(text) <= 40


def test_window_closed_and_sorting_and_overflow() -> None:
    ids = frozenset({f"w{i}" for i in (2, 10, 3, 4, 5, 6, 7)})
    text = summarize(snap(ids=ids), snap(ids=frozenset()))
    assert text == "closed w2,w3,w4,w5,w6 +2"


def test_region_mapping_and_origin() -> None:
    before = thumb(origin=(1920, 100), scale=4.0)
    after = thumb(origin=(1920, 100), scale=4.0, paint=((10, 20, 30, 25), 255))
    assert changed_region(before, after) == (1920 + 40, 100 + 80, 80, 20)


def test_noise_below_threshold_ignored() -> None:
    before = thumb()
    after = thumb(paint=((5, 5, 50, 50), 100 + PIXEL_THRESHOLD))
    assert changed_region(before, after) is None
    after = thumb(paint=((5, 5, 50, 50), 100 + PIXEL_THRESHOLD + 1))
    assert changed_region(before, after) is not None


def test_mismatched_thumbnails_count_as_fully_changed() -> None:
    region = changed_region(thumb(size=(10, 10), scale=2.0), thumb(size=(20, 10), scale=2.0))
    assert region == (0, 0, 40, 20)
    assert changed_region(thumb(origin=(0, 0)), thumb(origin=(5, 0))) is not None
    assert changed_region(thumb(scale=7.5), thumb(scale=8.0)) is not None


def test_region_minimum_size() -> None:
    region = changed_region(thumb(scale=0.1), thumb(scale=0.1, paint=((3, 3, 4, 4), 255)))
    assert region is not None
    assert region[2] >= 1
    assert region[3] >= 1


def test_untrusted_title_is_sanitised_in_summary() -> None:
    nasty = 'x"\nw9 shell "rm -rf" ' + "A" * 100
    text = summarize(snap(), snap(focus="w3", title=nasty))
    assert "\n" not in text
    assert text.count('"') == 2


def test_class_is_sanitised() -> None:
    text = summarize(snap(), snap(focus="w3", cls="my app\n" + "z" * 50, title=None))
    assert "\n" not in text
    assert "my_app" in text
    assert len(text.split(" ")[2]) <= MAX_CLASS_CHARS


def test_sanitize_short_text_unchanged() -> None:
    assert sanitize("hello", 40) == "hello"


@given(st.text(), st.integers(min_value=2, max_value=60))
def test_sanitize_properties(text: str, limit: int) -> None:
    out = sanitize(text, limit)
    assert len(out) <= limit
    assert '"' not in out
    assert all(unicodedata.category(ch)[0] != "C" for ch in out)
    assert "\n" not in out
    assert "\r" not in out


@given(st.text())
def test_title_in_summary_is_one_clean_line(title: str) -> None:
    text = summarize(snap(), snap(focus="w3", title=title))
    assert len(text.splitlines()) == 1
    quoted = text[text.index('"') + 1 : text.rindex('"')] if '"' in text else ""
    assert len(quoted) <= MAX_TITLE_CHARS
