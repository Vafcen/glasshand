"""Re-reading one element's extents for id targets (P3-12)."""

import asyncio
from typing import Any

import pytest

from glasshand.a11y.element import read_extents
from glasshand.a11y.tree import _STATE_NAMES
from glasshand.errors import ErrorCode, GlasshandError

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
        assert (member, signature, body) == ("GetExtents", "u", [0])  # screen coordinates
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
