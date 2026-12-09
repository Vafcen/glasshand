"""Pointer actions with fakes: K7, ordering, dead zones and injected faults."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.input.pointer import MAX_CLICK_COUNT, MAX_SCROLL_AMOUNT, Pointer
from glasshand.x11.connection import Geometry, MonitorInfo
from glasshand.x11.monitors import MonitorLayout

LAYOUT = MonitorLayout.build(
    (
        MonitorInfo("DP-0", True, 0, 0, 2560, 1440),
        MonitorInfo("DP-3", False, 315, 1440, 1920, 1080),
    ),
    Geometry(0, 0, 2560, 2520),
)
M1 = (100, 100)
M2 = (400, 2000)
DEAD = (100, 2000)


class Boom(Exception):
    """Injected fault."""


class World:
    """Fake X server and fake journal sharing one event log."""

    def __init__(self, fail_on: set[str] | None = None) -> None:
        self.log: list[str] = []
        self.x_down: set[int] = set()
        self.journal: set[int] = set()
        self.fail_on = fail_on or set()
        self.motions: list[tuple[int, int]] = []
        self.fail_motion_at = 0

    def _maybe_fail(self, op: str) -> None:
        if op in self.fail_on:
            raise Boom(op)

    def fake_button(self, button: int, press: bool) -> None:
        op = "press" if press else "release"
        self.log.append(f"x-{op}-{button}")
        self._maybe_fail(op)
        (self.x_down.add if press else self.x_down.discard)(button)

    def log_motions(self) -> list[str]:
        return [entry for entry in self.log if entry == "motion"]

    def fake_motion(self, x: int, y: int) -> None:
        self.log.append("motion")
        self._maybe_fail("motion")
        if len(self.log_motions()) == self.fail_motion_at:
            raise Boom("motion")
        self.motions.append((x, y))

    def down_button(self, button: int) -> None:
        self.log.append(f"j-down-{button}")
        self._maybe_fail("jdown")
        self.journal.add(button)

    def up_button(self, button: int) -> None:
        self.log.append(f"j-up-{button}")
        self._maybe_fail("jup")
        self.journal.discard(button)


def make(world: World) -> Pointer:
    return Pointer(world, world, lambda: LAYOUT)


def test_move_goes_to_point() -> None:
    world = World()
    make(world).move(*M2)
    assert world.motions == [M2]
    assert world.log == ["motion"]


def test_click_ordering_journal_around_xtest() -> None:
    world = World()
    make(world).click(*M1, button=3)
    assert world.log == ["motion", "j-down-3", "x-press-3", "x-release-3", "j-up-3"]
    assert not world.x_down
    assert not world.journal


def test_double_click_is_two_full_pairs() -> None:
    world = World()
    make(world).click(*M1, count=2)
    pair = ["j-down-1", "x-press-1", "x-release-1", "j-up-1"]
    assert world.log == ["motion", *pair, *pair]


@pytest.mark.parametrize(
    ("direction", "button"), [("up", 4), ("down", 5), ("left", 6), ("right", 7)]
)
def test_scroll_uses_wheel_buttons(direction: str, button: int) -> None:
    world = World()
    make(world).scroll(*M2, direction, 3)
    assert world.log.count(f"x-press-{button}") == 3
    assert world.log.count(f"x-release-{button}") == 3
    assert not world.journal


def test_drag_ordering_and_end_point() -> None:
    world = World()
    make(world).drag(M1, (500, 300))
    assert world.log[:3] == ["motion", "j-down-1", "x-press-1"]
    assert world.log[-2:] == ["x-release-1", "j-up-1"]
    assert world.motions[0] == M1
    assert world.motions[-1] == (500, 300)
    assert not world.x_down
    assert not world.journal


def test_k7_drag_interrupted_releases_button_and_empties_journal() -> None:
    world = World()
    world.fail_motion_at = 3  # start motion, first drag step, then the second step fails
    with pytest.raises(Boom):
        make(world).drag(M1, (900, 900))
    assert not world.x_down
    assert not world.journal
    assert world.log[-2:] == ["x-release-1", "j-up-1"]


def test_journal_down_failure_presses_nothing() -> None:
    world = World(fail_on={"jdown"})
    with pytest.raises(Boom):
        make(world).click(*M1)
    assert "x-press-1" not in world.log
    assert not world.x_down


def test_release_failure_keeps_journal_entry() -> None:
    world = World(fail_on={"release"})
    with pytest.raises(Boom):
        make(world).click(*M1)
    assert world.journal == {1}
    assert "j-up-1" not in world.log


def test_press_failure_still_releases() -> None:
    world = World(fail_on={"press"})
    with pytest.raises(Boom):
        make(world).click(*M1)
    assert "x-release-1" in world.log
    assert not world.journal


@pytest.mark.parametrize("action", ["move", "click", "scroll"])
def test_dead_zone_is_off_screen(action: str) -> None:
    world = World()
    pointer = make(world)
    with pytest.raises(GlasshandError) as info:
        if action == "move":
            pointer.move(*DEAD)
        elif action == "click":
            pointer.click(*DEAD)
        else:
            pointer.scroll(*DEAD, "down", 1)
    assert info.value.code is ErrorCode.OFF_SCREEN
    assert world.log == []


@pytest.mark.parametrize("point", [(-1, 0), (2560, 0), (0, 2520), DEAD])
def test_drag_checks_both_ends_before_moving(point: tuple[int, int]) -> None:
    for start, end in ((point, M1), (M1, point)):
        world = World()
        with pytest.raises(GlasshandError) as info:
            make(world).drag(start, end)
        assert info.value.code is ErrorCode.OFF_SCREEN
        assert world.log == []


def test_layout_is_read_on_every_action() -> None:
    world = World()
    layouts = [LAYOUT, MonitorLayout.build((), Geometry(0, 0, 10, 10))]
    pointer = Pointer(world, world, lambda: layouts.pop(0))
    pointer.move(*M1)
    with pytest.raises(GlasshandError):
        pointer.move(*M1)


@pytest.mark.parametrize(
    ("kwargs"),
    [
        {"button": 0},
        {"button": 4},
        {"count": 0},
        {"count": MAX_CLICK_COUNT + 1},
    ],
)
def test_click_rejects_bad_args(kwargs: dict[str, int]) -> None:
    with pytest.raises(GlasshandError) as info:
        make(World()).click(*M1, **kwargs)
    assert info.value.code is ErrorCode.INVALID_ARGS


@pytest.mark.parametrize(
    ("direction", "amount"), [("sideways", 1), ("up", 0), ("up", MAX_SCROLL_AMOUNT + 1)]
)
def test_scroll_rejects_bad_args(direction: str, amount: int) -> None:
    with pytest.raises(GlasshandError) as info:
        make(World()).scroll(*M1, direction, amount)
    assert info.value.code is ErrorCode.INVALID_ARGS


_ACTIONS = st.sampled_from(["move", "click", "double", "right", "scroll", "drag"])


@given(
    actions=st.lists(_ACTIONS, min_size=1, max_size=8),
    fail_on=st.sets(st.sampled_from(["motion", "press", "jdown", "jup"])),
    fail_at=st.integers(min_value=0, max_value=40),
)
def test_injected_faults_leave_nothing_down(
    actions: list[str], fail_on: set[str], fail_at: int
) -> None:
    """Release never fails here, so after any fault no button is down and none is journaled
    (except when the journal UP itself failed: then X is clean and the journal is a superset)."""
    world = World()
    pointer = make(world)
    original = world._maybe_fail
    count = 0

    def injector(op: str) -> None:
        nonlocal count
        count += 1
        if op in fail_on and count >= fail_at:
            raise Boom(op)
        original(op)

    world._maybe_fail = injector  # type: ignore[method-assign]
    for action in actions:
        try:
            if action == "move":
                pointer.move(*M1)
            elif action == "click":
                pointer.click(*M2)
            elif action == "double":
                pointer.click(*M1, count=2)
            elif action == "right":
                pointer.click(*M1, button=3)
            elif action == "scroll":
                pointer.scroll(*M1, "left", 2)
            else:
                pointer.drag(M1, M2)
        except Boom:
            pass
        assert not world.x_down
        assert world.x_down <= world.journal or not world.journal
        if "jup" not in fail_on:
            assert not world.journal
