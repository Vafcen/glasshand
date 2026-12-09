"""Real guardian and worker processes: K3, K4, K6 and K10 from QUALITY.md §4.1, no X11.

Only processes are involved: the release callback appends a timestamped line to a file, so the
bounds are checked on ``time.monotonic()`` (system-wide on Linux). The final X-level assertion
(XQueryKeymap shows nothing down) comes with the keyboard task.
"""

import contextlib
import os
import signal
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from glasshand.guardian.supervisor import EXIT_OK, EXIT_WATCHDOG, EXIT_WORKER_FAILED

pytestmark = pytest.mark.regression

HARNESS = Path(__file__).resolve().parent.parent / "guardian_harness.py"
SRC = Path(__file__).resolve().parents[2] / "src"
BOUND_S = 0.2
MAX_HOLD_MS = 500


def _wait_for[T](probe: Callable[[], T | None], timeout: float = 10.0) -> T:
    deadline = time.monotonic() + timeout
    while True:
        value = probe()
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for the process under test")
        time.sleep(0.002)


def _gone(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] == "Z"  # a zombie is dead, only not yet reaped


class Rig:
    """A guardian process (``guardian_harness.py``) with its workdir and stdin pipe."""

    def __init__(self, workdir: Path, mode: str, max_hold_ms: int = MAX_HOLD_MS) -> None:
        self.workdir = workdir
        self.stdin_w: int | None
        stdin_r, self.stdin_w = os.pipe()
        devnull = os.open(os.devnull, os.O_RDWR | os.O_CLOEXEC)
        env = dict(os.environ, PYTHONPATH=str(SRC))
        argv = [sys.executable, str(HARNESS), "guardian", str(workdir), mode, str(max_hold_ms)]
        actions = [(os.POSIX_SPAWN_DUP2, stdin_r, 0), (os.POSIX_SPAWN_DUP2, devnull, 1)]
        self.pid = os.posix_spawn(sys.executable, argv, env, file_actions=actions)
        os.close(stdin_r)
        os.close(devnull)
        self.exit_status: int | None = None

    def lines(self, name: str) -> list[tuple[float, str]]:
        path = self.workdir / name
        if not path.exists():
            return []
        return [
            (float(a), b) for a, b in (ln.split(" ", 1) for ln in path.read_text().splitlines())
        ]

    def worker_pids(self) -> list[int]:
        return [int(t.split()[1]) for _, t in self.lines("worker.log") if t.startswith("ready")]

    def wait_workers(self, count: int) -> list[int]:
        return _wait_for(lambda: pids if len(pids := self.worker_pids()) >= count else None)

    def wait_log(self, name: str, text: str) -> float:
        return _wait_for(lambda: next((t for t, line in self.lines(name) if line == text), None))

    def first_release(self) -> tuple[float, str]:
        return _wait_for(lambda: ((r := self.lines("release.log")) and r[0]) or None)

    def close_stdin(self) -> None:
        if self.stdin_w is not None:
            os.close(self.stdin_w)
            self.stdin_w = None

    def wait_exit(self, timeout: float = 10.0) -> int:
        def probe() -> int | None:
            pid, raw = os.waitpid(self.pid, os.WNOHANG)
            return os.waitstatus_to_exitcode(raw) if pid else None

        self.exit_status = _wait_for(probe, timeout)
        return self.exit_status

    def cleanup(self) -> None:
        self.close_stdin()
        if self.exit_status is None:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        for pid in self.worker_pids():  # by pid, never by pattern
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


@pytest.fixture
def rig_factory(tmp_path: Path) -> Iterator[Callable[..., Rig]]:
    rigs: list[Rig] = []

    def make(mode: str, max_hold_ms: int = MAX_HOLD_MS) -> Rig:
        rig = Rig(tmp_path, mode, max_hold_ms)
        rigs.append(rig)
        return rig

    yield make
    for rig in rigs:
        rig.cleanup()


def test_k3_worker_sigkill_releases_within_200ms(rig_factory: Callable[..., Rig]) -> None:
    rig = rig_factory("hold")
    (worker,) = rig.wait_workers(1)
    killed_at = time.monotonic()
    os.kill(worker, signal.SIGKILL)
    released_at, items = rig.first_release()
    assert items == "key:38"
    assert released_at - killed_at < BOUND_S
    assert rig.wait_exit() == EXIT_WORKER_FAILED  # no restart: the MCP client restarts us
    assert rig.worker_pids() == [worker]


def test_k4_worker_sigstop_released_by_watchdog_worker_killed_guardian_exits(
    rig_factory: Callable[..., Rig],
) -> None:
    rig = rig_factory("hold")
    (worker,) = rig.wait_workers(1)
    stopped_at = time.monotonic()
    os.kill(worker, signal.SIGSTOP)
    released_at, items = rig.first_release()
    assert items == "key:38"
    assert released_at - stopped_at < MAX_HOLD_MS / 1000 + BOUND_S
    assert rig.wait_exit() == EXIT_WATCHDOG
    assert _gone(worker)  # the frozen worker was killed
    assert rig.worker_pids() == [worker]  # and not restarted
    assert len(rig.lines("release.log")) == 1


def test_k6_guardian_killed_worker_sees_eof_and_exits_within_200ms(
    rig_factory: Callable[..., Rig],
) -> None:
    rig = rig_factory("eof")  # the worker ignores SIGTERM: only the journal EOF can end it
    (worker,) = rig.wait_workers(1)
    killed_at = time.monotonic()
    os.kill(rig.pid, signal.SIGKILL)
    eof_at = rig.wait_log("worker.log", "eof")
    assert eof_at - killed_at < BOUND_S
    _wait_for(lambda: True if _gone(worker) else None, BOUND_S)
    assert time.monotonic() - killed_at < BOUND_S


def test_k6_guardian_killed_worker_gets_pdeathsig(rig_factory: Callable[..., Rig]) -> None:
    rig = rig_factory("pdeath")
    rig.wait_workers(1)
    killed_at = time.monotonic()
    os.kill(rig.pid, signal.SIGKILL)
    assert rig.wait_log("worker.log", "sigterm") - killed_at < BOUND_S


def test_k10_stdin_closed_mid_batch_worker_exits_and_keys_are_released(
    rig_factory: Callable[..., Rig],
) -> None:
    rig = rig_factory("stdin")
    (worker,) = rig.wait_workers(1)
    closed_at = time.monotonic()
    rig.close_stdin()
    released_at, items = rig.first_release()
    assert items == "key:38"
    assert released_at - closed_at < BOUND_S
    assert rig.wait_exit() == EXIT_OK  # a clean worker exit ends the guardian
    assert _gone(worker)
    assert rig.worker_pids() == [worker]
