"""Pointer clicks on the isolated Xvfb display, observed by a tiny X client (tests/apps)."""

import queue
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from glasshand.input.pointer import Pointer
from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorLayout

pytestmark = pytest.mark.integration

CLICKLOG = Path(__file__).resolve().parents[1] / "apps" / "clicklog.py"
EVENT_TIMEOUT_S = 5.0
TOLERANCE = 1


class _NullJournal:
    def down_button(self, button: int) -> None: ...

    def up_button(self, button: int) -> None: ...


class ClickLog:
    """Reads the events printed by the clicklog client."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self._lines: queue.Queue[str] = queue.Queue()
        assert proc.stdout is not None
        threading.Thread(target=self._pump, args=(proc.stdout,), daemon=True).start()
        assert self.next_line() == "ready"

    def _pump(self, stream: object) -> None:
        for line in stream:  # type: ignore[attr-defined]
            self._lines.put(line.strip())

    def next_line(self) -> str:
        return self._lines.get(timeout=EVENT_TIMEOUT_S)

    def event(self) -> tuple[str, int, int, int]:
        kind, button, x, y = self.next_line().split()
        return kind, int(button), int(x), int(y)


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def log(x_display: str) -> Iterator[ClickLog]:
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, display from the guarded fixture
        [sys.executable, str(CLICKLOG), x_display],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        yield ClickLog(proc)
    finally:
        proc.terminate()
        proc.wait(timeout=EVENT_TIMEOUT_S)
        assert proc.stdout is not None
        proc.stdout.close()


@pytest.fixture
def pointer(conn: XConnection) -> Pointer:
    return Pointer(conn, _NullJournal(), lambda: MonitorLayout.read(conn))


def _near(actual: tuple[int, int], expected: tuple[int, int]) -> bool:
    return all(abs(a - e) <= TOLERANCE for a, e in zip(actual, expected, strict=True))


@pytest.mark.parametrize("point", [(100, 100), (2000, 1000), (400, 2000), (2200, 2500)])
def test_click_lands_on_point_on_both_monitors(
    pointer: Pointer, conn: XConnection, log: ClickLog, point: tuple[int, int]
) -> None:
    pointer.click(*point)
    press = log.event()
    release = log.event()
    assert press[:2] == ("press", 1)
    assert release[:2] == ("release", 1)
    assert _near(press[2:], point)
    assert _near(release[2:], point)
    assert not conn.query_pointer().buttons_down


def test_double_right_click_and_scroll(pointer: Pointer, conn: XConnection, log: ClickLog) -> None:
    pointer.click(400, 2000, button=3, count=2)
    assert [log.event()[:2] for _ in range(4)] == [
        ("press", 3),
        ("release", 3),
        ("press", 3),
        ("release", 3),
    ]
    pointer.scroll(100, 100, "down", 2)
    assert [log.event()[:2] for _ in range(4)] == [
        ("press", 5),
        ("release", 5),
        ("press", 5),
        ("release", 5),
    ]
    assert not conn.query_pointer().buttons_down


def test_drag_ends_on_target_with_button_released(
    pointer: Pointer, conn: XConnection, log: ClickLog
) -> None:
    pointer.drag((100, 100), (600, 900))
    press = log.event()
    release = log.event()
    assert press[:2] == ("press", 1)
    assert _near(press[2:], (100, 100))
    assert release[:2] == ("release", 1)
    assert _near(release[2:], (600, 900))
    assert not conn.query_pointer().buttons_down
