"""Re-reading one element's extents for id targets (P3-12)."""

import asyncio
from typing import Any

import pytest

from glasshand.a11y.element import on_screen, read_extents, window_offset
from glasshand.a11y.tree import _STATE_NAMES
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.connection import Geometry

REF = (":1.9", "/n/1")


def state_words(*names: str) -> list[int]:
    words = [0, 0]
    for name in names:
        bit = _STATE_NAMES.index(name)
        words[bit // 32] |= 1 << (bit % 32)
    return words


class Bus:
    def __init__(self, states: list[int], extents: Any = None, error: Exception | None = None):
        self.states = states
        self.extents = extents
        self.error = error
        self.coords = 0  # screen
        self.calls: list[str] = []

    async def call(  # noqa: PLR0913, PLR0917 - mirrors TreeBus.call
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        assert (dest, path) == REF
        self.calls.append(member)
        if member == "GetState":
            return [self.states]
        assert (member, signature, body) == ("GetExtents", "u", [self.coords])
        if self.error is not None:
            raise self.error
        return [self.extents]

    async def applications(self) -> list[Any]:  # pragma: no cover - unused by read_extents
        return []


def read(bus: Bus) -> Any:
    return asyncio.run(read_extents(bus, REF))


def test_reads_state_then_extents() -> None:
    bus = Bus(state_words("showing", "enabled"), [10, 20, 30, 40])
    assert read(bus) == (10, 20, 30, 40)
    assert bus.calls == ["GetState", "GetExtents"]
    assert read(Bus(state_words("showing"), (1, 2, 3, 4))) == (1, 2, 3, 4)


def test_relative_extents_ask_for_window_coordinates() -> None:
    bus = Bus(state_words("showing"), [1, 2, 3, 4])
    bus.coords = 1
    assert asyncio.run(read_extents(bus, REF, relative=True)) == (1, 2, 3, 4)


def test_not_showing_is_none_without_asking_for_extents() -> None:
    bus = Bus(state_words("visible", "enabled"), [10, 20, 30, 40])
    assert read(bus) is None
    assert bus.calls == ["GetState"]


@pytest.mark.parametrize("extents", [None, [], [1, 2, 3], [1, 2, 3, "x"], "abcd"])
def test_unusable_extents_are_none(extents: Any) -> None:
    assert read(Bus(state_words("showing"), extents)) is None


def test_missing_component_is_none() -> None:
    error = GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "GetExtents failed")
    assert read(Bus(state_words("showing"), error=error)) is None


@pytest.mark.parametrize("code", [ErrorCode.STALE_ID, ErrorCode.TIMEOUT])
def test_gone_and_slow_elements_raise(code: ErrorCode) -> None:
    with pytest.raises(GlasshandError) as exc:
        read(Bus(state_words("showing"), error=GlasshandError(code, "x")))
    assert exc.value.code is code


CLIENT = Geometry(1070, 427, 420, 600)
OUTER = Geometry(1070, 397, 420, 630)  # with a title bar


@pytest.mark.parametrize(
    ("frame", "expected"),
    [
        ((1070, 427, 420, 600), True),  # client rectangle
        ((1072, 399, 420, 630), True),  # frame rectangle, within 4 px
        ((0, 0, 420, 600), False),  # GTK4: every screen extent is at the origin
        ((1070, 427, 100, 100), False),
        ((900, 427, 420, 600), False),
        (None, False),
    ],
)
def test_on_screen(frame: Any, expected: bool) -> None:
    assert on_screen(frame, CLIENT, OUTER) is expected


def test_a_frame_at_the_origin_is_never_proof_of_screen_extents() -> None:
    at_origin = Geometry(0, 0, 420, 600)
    assert not on_screen((0, 0, 420, 600), at_origin, at_origin)


MARGINS = (26, 26, 23, 29)


@pytest.mark.parametrize(
    ("frame", "margins", "offset"),
    [
        ((0, 0, 420, 600), None, (1070, 427)),
        ((2, 3, 418, 602), None, (1068, 424)),
        ((0, 0, 368, 548), MARGINS, (1096, 450)),  # client-side decorations: skip the shadow
        ((0, 0, 420, 600), MARGINS, (1070, 427)),  # frame includes the shadow
    ],
)
def test_offset_of_window_relative_extents(
    frame: tuple[int, int, int, int], margins: Any, offset: tuple[int, int]
) -> None:
    assert window_offset(frame, CLIENT, margins) == offset


@pytest.mark.parametrize(
    "frame",
    [None, (0, 0, 0, 0), (0, 0, 100, 100), (0, 0, 420, 100), (5, 5, -420, 600), (0, 0, 420, 630)],
)
@pytest.mark.parametrize("margins", [None, MARGINS])
def test_unknown_or_mismatched_frame_is_refused(frame: Any, margins: Any) -> None:
    with pytest.raises(GlasshandError) as exc:
        window_offset(frame, CLIENT, margins)
    assert exc.value.code is ErrorCode.INVALID_ARGS
    assert "cannot place elements" in exc.value.message
