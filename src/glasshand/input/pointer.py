"""Pointer actions: move, click, scroll and drag in global root coordinates (DESIGN.md §2, §6).

Safety properties (THREAT_MODEL.md §5.1):

* Every point is checked against the monitor layout before anything moves; a point in a dead
  zone or beyond the root raises ``OFF_SCREEN`` (for a drag, both ends are checked first).
* Every button press goes through one context manager: the journal learns about the press
  *before* XTest sees it, the XTest release runs in ``finally``, and the journal ``UP`` is sent
  only after the release succeeded. If the release itself fails the journal keeps the button,
  so the guardian can still release it.
* There is no API that holds a button: a drag is one atomic call that releases button 1 even
  when the motion fails half way.
"""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Final, Protocol

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11.monitors import OFF_SCREEN, MonitorLayout

BUTTON_LEFT: Final = 1
BUTTON_MIDDLE: Final = 2
BUTTON_RIGHT: Final = 3
WHEEL_BUTTONS: Final = {"up": 4, "down": 5, "left": 6, "right": 7}
"""Wheel directions and the X buttons that emulate them."""

MAX_CLICK_COUNT: Final = 3
MAX_SCROLL_AMOUNT: Final = 50
DRAG_STEPS: Final = 4
"""Motion events between press and release, so toolkits see a real drag."""


class PointerBackend(Protocol):
    """The XTest operations the pointer needs (``XConnection`` satisfies this)."""

    def fake_button(self, button: int, press: bool) -> None: ...

    def fake_motion(self, x: int, y: int) -> None: ...


class ButtonJournal(Protocol):
    """The journal operations the pointer needs (``JournalClient`` satisfies this)."""

    def down_button(self, button: int) -> None: ...

    def up_button(self, button: int) -> None: ...


class Pointer:
    """Journaled pointer input. ``layout`` is called on every action, so changes are seen."""

    def __init__(
        self,
        backend: PointerBackend,
        journal: ButtonJournal,
        layout: Callable[[], MonitorLayout],
    ) -> None:
        self._backend = backend
        self._journal = journal
        self._layout = layout

    def move(self, x: int, y: int) -> None:
        """Move the pointer to the root point (``x``, ``y``)."""
        self._check_points(((x, y),))
        self._backend.fake_motion(x, y)

    def click(self, x: int, y: int, button: int = BUTTON_LEFT, count: int = 1) -> None:
        """Click ``button`` (1..3) ``count`` times (1..3) at the root point.

        Each click is a full press/release pair, so ``count=2`` is a double click.
        """
        if not BUTTON_LEFT <= button <= BUTTON_RIGHT:
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"click button must be 1..3, got {button}")
        if not 1 <= count <= MAX_CLICK_COUNT:
            raise GlasshandError(
                ErrorCode.INVALID_ARGS, f"click count must be 1..{MAX_CLICK_COUNT}, got {count}"
            )
        self._check_points(((x, y),))
        self._backend.fake_motion(x, y)
        for _ in range(count):
            self._tap(button)

    def scroll(self, x: int, y: int, direction: str, amount: int) -> None:
        """Scroll ``amount`` wheel notches (1..50) up, down, left or right at the root point."""
        button = WHEEL_BUTTONS.get(direction)
        if button is None:
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"unknown scroll direction {direction!r}")
        if not 1 <= amount <= MAX_SCROLL_AMOUNT:
            raise GlasshandError(
                ErrorCode.INVALID_ARGS,
                f"scroll amount must be 1..{MAX_SCROLL_AMOUNT}, got {amount}",
            )
        self._check_points(((x, y),))
        self._backend.fake_motion(x, y)
        for _ in range(amount):
            self._tap(button)

    def drag(self, start: tuple[int, int], end: tuple[int, int]) -> None:
        """Press button 1 at ``start``, move to ``end`` and release; always releases."""
        self._check_points((start, end))
        self._backend.fake_motion(*start)
        with self._pressed(BUTTON_LEFT):
            for step in range(1, DRAG_STEPS + 1):
                self._backend.fake_motion(
                    start[0] + (end[0] - start[0]) * step // DRAG_STEPS,
                    start[1] + (end[1] - start[1]) * step // DRAG_STEPS,
                )

    # -- internals -------------------------------------------------------------------

    def _check_points(self, points: tuple[tuple[int, int], ...]) -> None:
        layout = self._layout()
        for x, y in points:
            if layout.classify(x, y) == OFF_SCREEN:
                raise GlasshandError(ErrorCode.OFF_SCREEN, f"point ({x}, {y}) is not on a monitor")

    def _tap(self, button: int) -> None:
        with self._pressed(button):
            pass

    @contextmanager
    def _pressed(self, button: int) -> Iterator[None]:
        """Journal DOWN, press, yield, release in ``finally``, then journal UP."""
        self._journal.down_button(button)
        released = False
        try:
            try:
                self._backend.fake_button(button, True)
                yield
            finally:
                self._backend.fake_button(button, False)
                released = True
        finally:
            # Only a confirmed release clears the journal; otherwise the guardian keeps it.
            if released:
                self._journal.up_button(button)
