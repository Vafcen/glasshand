"""Screenshots with a fake image source (synthetic pixels, no X server)."""

import dataclasses
import io
from types import SimpleNamespace

import pytest
from PIL import Image

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import WindowInfo
from glasshand.x11.capture import KEEP_SCREENSHOTS, Screenshots
from glasshand.x11.connection import Geometry, MonitorInfo, RawImage, XConnection, XConnectionError
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowSnapshot

ONE = MonitorLayout.build((MonitorInfo("DP-0", True, 0, 0, 1000, 800),), Geometry(0, 0, 1000, 800))
USER = MonitorLayout.build(
    (
        MonitorInfo("DP-0", True, 0, 0, 2560, 1440),
        MonitorInfo("DP-3", False, 315, 1440, 1920, 1080),
    ),
    Geometry(0, 0, 2560, 2520),
)
WHITE = (255, 255, 255)
BLACK = (0, 0, 0)


class FakeSource:
    """A root filled with one colour; records the grabs."""

    def __init__(self, layout: MonitorLayout, colour: tuple[int, int, int] = WHITE) -> None:
        self.colour = colour
        self.layout = layout
        self.grabs: list[tuple[int, int, int, int]] = []

    def root_image(self, x: int, y: int, width: int, height: int) -> RawImage:
        self.grabs.append((x, y, width, height))
        return RawImage(width, height, bytes(self.colour) * (width * height))


def snap(
    wid: str, geometry: Geometry, layout: MonitorLayout = ONE, active: bool = False
) -> WindowSnapshot:
    info = WindowInfo("app", "App", None, None, None)
    return WindowSnapshot(
        wid, int(wid[1:]), info, geometry, layout.monitor_of_rect(geometry), active
    )


def make(
    layout: MonitorLayout = ONE,
    windows: tuple[WindowSnapshot, ...] = (),
    denied: frozenset[str] = frozenset(),
) -> tuple[Screenshots, FakeSource]:
    source = FakeSource(layout)
    shots = Screenshots(
        source,
        lambda: layout,
        lambda _layout: windows,
        lambda _layout: next((w for w in windows if w.active), None),
        lambda window: window.id not in denied,
    )
    return shots, source


def decode(png: bytes) -> Image.Image:
    img = Image.open(io.BytesIO(png))
    img.load()
    return img


def invalid(call: object) -> None:
    assert callable(call)
    with pytest.raises(GlasshandError) as info:
        call()
    assert info.value.code is ErrorCode.INVALID_ARGS


# -- masking ---------------------------------------------------------------------------


def test_denied_window_is_black_at_full_resolution() -> None:
    win = snap("w1", Geometry(300, 300, 300, 200))
    shots, _ = make(windows=(win,), denied=frozenset({"w1"}))
    img = decode(shots.capture(max_side=1568).png).convert("RGB")
    assert img.size == (1000, 800)
    assert img.getpixel((450, 450)) == BLACK
    assert img.getpixel((590, 490)) == BLACK
    assert img.getpixel((299, 299)) == WHITE
    assert img.getpixel((600, 500)) == WHITE
    # The label is drawn in the top-left corner of the masked rectangle.
    assert any(img.getpixel((x, y)) != BLACK for x in range(300, 420) for y in range(300, 340))


def test_denied_window_is_masked_over_its_whole_frame() -> None:
    client = Geometry(300, 330, 300, 200)
    win = snap("w1", client)
    framed = dataclasses.replace(win, frame=Geometry(296, 300, 308, 234))  # title bar above
    shots, _ = make(windows=(framed,), denied=frozenset({"w1"}))
    img = decode(shots.capture(max_side=1568).png).convert("RGB")
    assert img.getpixel((450, 310)) == BLACK  # inside the title bar
    assert img.getpixel((297, 500)) == BLACK  # inside the left border
    assert img.getpixel((450, 532)) == BLACK  # inside the bottom border
    assert img.getpixel((450, 299)) == WHITE
    assert img.getpixel((604, 500)) == WHITE


def test_allowed_window_capture_still_crops_to_the_client_rectangle() -> None:
    win = snap("w1", Geometry(300, 330, 300, 200))
    framed = dataclasses.replace(win, frame=Geometry(296, 300, 308, 234))
    shots, source = make(windows=(framed,))
    shot = shots.capture(window="w1")
    assert source.grabs == [(300, 330, 300, 200)]
    assert (shot.meta.origin_x, shot.meta.origin_y) == (300, 330)


def test_masking_happens_before_downscale() -> None:
    # A 2x2 mask in a white image: masked before the downscale it is averaged into its
    # neighbours (stays bright); a block filled after the downscale would be pure black.
    win = snap("w1", Geometry(500, 400, 2, 2))
    shots, _ = make(windows=(win,), denied=frozenset({"w1"}))
    img = decode(shots.capture(max_side=256).png).convert("RGB")
    assert img.size == (256, 205)
    centre = img.getpixel((128, 102))
    assert isinstance(centre, tuple)
    assert min(centre) > 200


def test_allowed_windows_are_not_masked_and_partial_overlap_is_clipped() -> None:
    allowed = snap("w1", Geometry(0, 0, 100, 100))
    denied = snap("w2", Geometry(950, 750, 200, 200))  # hangs over the monitor corner
    shots, _ = make(windows=(allowed, denied), denied=frozenset({"w2"}))
    img = decode(shots.capture(max_side=1568).png).convert("RGB")
    assert img.getpixel((50, 50)) == WHITE
    assert img.getpixel((990, 790)) == BLACK


def test_window_that_moves_is_masked_at_both_places() -> None:
    first = snap("w1", Geometry(0, 0, 100, 100))
    second = snap("w1", Geometry(500, 500, 100, 100))
    calls = iter([(first,), (second,)])
    source = FakeSource(ONE)
    shots = Screenshots(
        source, lambda: ONE, lambda _l: next(calls), lambda _l: None, lambda _w: False
    )
    img = decode(shots.capture(max_side=1568).png).convert("RGB")
    assert img.getpixel((50, 90)) == BLACK
    assert img.getpixel((550, 590)) == BLACK


def test_dead_zones_are_black() -> None:
    shots, source = make(USER)
    shot = shots.capture(region=[0, 1400, 2560, 200], max_side=1568)
    assert source.grabs == [(0, 1400, 2560, 200)]
    img = decode(shot.png).convert("RGB")
    sx = img.width / 2560
    assert img.getpixel((int(100 * sx), int(100 * sx))) == BLACK  # x<315, y>=1440: dead
    assert img.getpixel((int(1000 * sx), int(100 * sx))) == WHITE  # on m2
    assert img.getpixel((int(1000 * sx), int(20 * sx))) == WHITE  # on m1


# -- targets ---------------------------------------------------------------------------


def test_default_target_is_the_monitor_of_the_focused_window_else_primary() -> None:
    focused = snap("w1", Geometry(400, 1600, 200, 200), USER, active=True)
    shots, source = make(USER, (focused,))
    assert shots.capture().meta.monitor == "m2"
    assert source.grabs[-1] == (315, 1440, 1920, 1080)
    shots, source = make(USER)
    assert shots.capture().meta.monitor == "m1"
    assert source.grabs[-1] == (0, 0, 2560, 1440)


def test_focused_window_off_every_monitor_falls_back_to_primary() -> None:
    off = snap("w1", Geometry(10, 2000, 50, 50), USER, active=True)  # in the dead zone
    shots, _ = make(USER, (off,))
    assert shots.capture().meta.monitor == "m1"


def test_no_primary_monitor_is_an_error() -> None:
    empty = MonitorLayout.build((), Geometry(0, 0, 100, 100))
    shots, _ = make(empty)
    invalid(shots.capture)


def test_explicit_monitor_and_unknown_monitor() -> None:
    shots, _ = make(USER)
    assert shots.capture(monitor="m2").meta.summary.endswith("from 315,1440 1920x1080")
    invalid(lambda: shots.capture(monitor="m9"))


def test_window_capture_crops_and_clips_to_the_root() -> None:
    win = snap("w1", Geometry(900, 700, 300, 300))
    shots, source = make(windows=(win,))
    shot = shots.capture(window="w1")
    assert source.grabs == [(900, 700, 100, 100)]
    assert shot.meta.summary == "s1 m1 100x100 scale=1 from 900,700 100x100"


def test_window_capture_errors() -> None:
    win = snap("w1", Geometry(10, 10, 100, 100))
    gone = snap("w2", Geometry(2000, 2000, 100, 100))
    shots, _ = make(windows=(win, gone), denied=frozenset({"w1"}))
    with pytest.raises(GlasshandError) as info:
        shots.capture(window="w1")
    assert info.value.code is ErrorCode.APP_NOT_ALLOWED
    with pytest.raises(GlasshandError) as info:
        shots.capture(window="w7")
    assert info.value.code is ErrorCode.STALE_ID
    with pytest.raises(GlasshandError) as info:
        shots.capture(window="w2")
    assert info.value.code is ErrorCode.OFF_SCREEN


def test_region_in_root_pixels() -> None:
    shots, source = make()
    shot = shots.capture(region=[100, 50, 400, 200])
    assert source.grabs == [(100, 50, 400, 200)]
    assert shot.meta.summary == "s1 m1 400x200 scale=1 from 100,50 400x200"


def test_region_in_screenshot_space() -> None:
    shots, source = make(USER)
    first = shots.capture(monitor="m2", max_side=960)  # scale 0.5, origin 315,1440
    assert first.meta.scale == 0.5
    second = shots.capture(region=[100, 200, 50, 40], in_screenshot="s1")
    assert source.grabs[-1] == (315 + 200, 1440 + 400, 100, 80)
    assert second.meta.monitor == "m2"
    shots.capture(region=[0, 0, 10, 10], in_screenshot=None)


def test_region_outside_the_dead_zone_label_is_root() -> None:
    shots, _ = make(USER)
    assert shots.capture(region=[0, 2000, 100, 100]).meta.monitor == "root"


def test_invalid_arguments() -> None:
    shots, _ = make()
    invalid(lambda: shots.capture(region=[0, 0, 0, 10]))
    invalid(lambda: shots.capture(region=[0, 0, 10, 0]))
    invalid(lambda: shots.capture(region=[0, 0, 10]))
    invalid(lambda: shots.capture(region=[-1, 0, 10, 10]))
    invalid(lambda: shots.capture(region=[0, 0, 1001, 10]))
    invalid(lambda: shots.capture(region=[0, 790, 10, 11]))
    invalid(lambda: shots.capture(monitor="m1", region=[0, 0, 5, 5]))
    invalid(lambda: shots.capture(monitor="m1", window="w1"))
    invalid(lambda: shots.capture(in_screenshot="s1"))
    invalid(lambda: shots.capture(max_side=255))
    invalid(lambda: shots.capture(max_side=1569))


def test_region_in_stale_screenshot_space() -> None:
    shots, _ = make()
    with pytest.raises(GlasshandError) as info:
        shots.capture(region=[0, 0, 5, 5], in_screenshot="s1")
    assert info.value.code is ErrorCode.STALE_ID


# -- scale and output ------------------------------------------------------------------


@pytest.mark.parametrize(("max_side", "size"), [(256, (256, 144)), (1024, (1024, 576))])
def test_downscale_bounds(max_side: int, size: tuple[int, int]) -> None:
    shots, _ = make(USER)
    shot = shots.capture(monitor="m1", max_side=max_side)
    assert decode(shot.png).size == size
    assert (shot.meta.width, shot.meta.height) == size


def test_never_upscales() -> None:
    shots, _ = make(windows=(), layout=ONE)
    shot = shots.capture(region=[0, 0, 300, 200], max_side=1568)
    assert decode(shot.png).size == (300, 200)
    assert shot.meta.scale == 1


def test_thin_region_keeps_one_pixel() -> None:
    shots, _ = make(USER)
    shot = shots.capture(region=[0, 0, 2560, 1], max_side=256)
    assert decode(shot.png).size == (256, 1)


def test_summary_line_matches_the_design() -> None:
    shots, _ = make(USER)
    shots.capture(monitor="m2")
    shots.capture(monitor="m2")
    shots.capture(monitor="m2")
    shot = shots.capture(monitor="m1")
    assert shot.meta.summary == "s4 m1 1024x576 scale=0.4 from 0,0 2560x1440"


def test_grayscale_output() -> None:
    shots, _ = make()
    assert decode(shots.capture(gray=True).png).mode == "L"
    assert decode(shots.capture().png).mode == "RGB"


# -- ids, LRU and mapping -------------------------------------------------------------


def test_lru_keeps_eight_and_lookups_refresh() -> None:
    shots, _ = make()
    for _ in range(KEEP_SCREENSHOTS):
        shots.capture()
    shots.meta("s1")  # s1 is now the most recently used
    shots.capture()  # s9 evicts the oldest unused one: s2
    assert shots.meta("s1").id == "s1"
    with pytest.raises(GlasshandError) as info:
        shots.meta("s2")
    assert info.value.code is ErrorCode.STALE_ID
    assert shots.meta().id == "s1"  # the default is the most recently used


def test_ids_are_never_reused_and_unknown_ids_are_stale() -> None:
    shots, _ = make()
    with pytest.raises(GlasshandError) as info:
        shots.to_root(None, 1, 1)
    assert info.value.code is ErrorCode.STALE_ID
    assert shots.capture().meta.id == "s1"
    assert shots.capture().meta.id == "s2"
    with pytest.raises(GlasshandError) as info:
        shots.to_root("s99", 1, 1)
    assert info.value.code is ErrorCode.STALE_ID


@pytest.mark.parametrize("max_side", [512, 1024, 1568])
@pytest.mark.parametrize("monitor", ["m1", "m2"])
def test_mapping_round_trips(max_side: int, monitor: str) -> None:
    shots, _ = make(USER)
    meta = shots.capture(monitor=monitor, max_side=max_side).meta
    mon = USER.by_id(monitor)
    assert mon is not None
    assert shots.to_root(meta.id, 0, 0) == (mon.x, mon.y)
    for sx, sy in [(0, 0), (1, 1), (meta.width // 2, meta.height // 2), (meta.width - 1, 5)]:
        rx, ry = shots.to_root(meta.id, sx, sy)
        assert abs(rx - (mon.x + sx / meta.scale)) <= 1
        assert abs(ry - (mon.y + sy / meta.scale)) <= 1
        assert mon.contains(rx, ry)
        back = ((rx - mon.x) * meta.width / mon.width, (ry - mon.y) * meta.height / mon.height)
        assert abs(back[0] - sx) <= 1
        assert abs(back[1] - sy) <= 1


# -- facade ---------------------------------------------------------------------------


class FakeRoot:
    def __init__(self, depth: int, data: bytes) -> None:
        self.depth = depth
        self.data = data
        self.calls: list[tuple[int, ...]] = []

    def get_image(  # noqa: PLR0913, PLR0917 - mirrors the python-xlib signature
        self, x: int, y: int, w: int, h: int, fmt: int, mask: int
    ) -> SimpleNamespace:
        self.calls.append((x, y, w, h, fmt, mask))
        return SimpleNamespace(depth=self.depth, data=self.data)


def facade(root: FakeRoot, *, byte_order: int = 0, bpp: int = 32) -> XConnection:
    info = SimpleNamespace(
        min_keycode=8,
        max_keycode=255,
        image_byte_order=byte_order,
        pixmap_formats=[SimpleNamespace(depth=24, bits_per_pixel=bpp)],
    )
    display = SimpleNamespace(
        display=SimpleNamespace(info=info, socket=SimpleNamespace(shutdown=lambda how: None)),
        screen=lambda: SimpleNamespace(root=root),
    )
    return XConnection(display, 1.0)


def test_root_image_little_endian_bgrx_to_rgb() -> None:
    root = FakeRoot(24, bytes([3, 2, 1, 0, 30, 20, 10, 0]))  # B,G,R,pad per pixel
    image = facade(root).root_image(5, 6, 2, 1)
    assert image == RawImage(2, 1, bytes([1, 2, 3, 10, 20, 30]))
    assert root.calls == [(5, 6, 2, 1, 2, 0xFFFFFFFF)]  # X.ZPixmap == 2


def test_root_image_big_endian_xrgb_to_rgb() -> None:
    root = FakeRoot(24, bytes([0, 1, 2, 3]))
    assert facade(root, byte_order=1).root_image(0, 0, 1, 1).rgb == bytes([1, 2, 3])


@pytest.mark.parametrize(("depth", "bpp", "size"), [(16, 32, 4), (24, 16, 4), (24, 32, 3)])
def test_root_image_rejects_unsupported_formats(depth: int, bpp: int, size: int) -> None:
    with pytest.raises(XConnectionError):
        facade(FakeRoot(depth, bytes(size)), bpp=bpp).root_image(0, 0, 1, 1)


def test_root_image_rejects_empty_size() -> None:
    with pytest.raises(ValueError, match="positive"):
        facade(FakeRoot(24, b"")).root_image(0, 0, 0, 5)


def test_denied_window_outside_the_capture_is_ignored() -> None:
    win = snap("w1", Geometry(600, 600, 100, 100))
    shots, _ = make(windows=(win,), denied=frozenset({"w1"}))
    img = decode(shots.capture(region=[0, 0, 100, 100]).png).convert("RGB")
    assert img.getpixel((50, 50)) == WHITE
