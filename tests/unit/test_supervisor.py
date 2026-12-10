"""Unit tests for the supervisor loop (fake workers) and for the real process plumbing."""

import contextlib
import ctypes
import errno
import os
import select
import signal
import socket
import stat
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from glasshand.guardian import supervisor as sv
from glasshand.guardian.journal import GuardianState, Item, read_mirror
from glasshand.guardian.supervisor import (
    EXIT_OK,
    EXIT_RELEASE_FAILED,
    EXIT_WATCHDOG,
    EXIT_WORKER_FAILED,
    ProcessSpawner,
    ProcessWorker,
    Supervisor,
    SupervisorConfig,
    exit_on_guardian_eof,
    journal_client_from_fd,
    set_parent_death_signal,
    worker_argv,
)

KEY38 = Item("key", 38)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class FakeWorker:
    """A worker driven by the test: ``on_poll(n)`` runs at the n-th poll and may end it."""

    def __init__(self, pid: int, peer: socket.socket, on_poll: Callable[[int], None]) -> None:
        self.pid = pid
        self.peer = peer
        self.status: int | None = None
        self.polls = 0
        self.signals: list[int] = []
        self.killed = False
        self.closed = False
        self.obeys_signals = True
        self.fd: int | None = None
        self._on_poll = on_poll

    def fileno(self) -> int | None:
        return self.fd

    def poll(self) -> int | None:
        self.polls += 1
        self._on_poll(self.polls)
        return self.status

    def wait(self) -> int:
        assert self.status is not None
        return self.status

    def send_signal(self, signum: int) -> None:
        self.signals.append(signum)
        if self.obeys_signals and self.status is None:
            self.status = -signum

    def kill(self) -> None:
        self.killed = True
        self.status = -signal.SIGKILL

    def close(self) -> None:
        self.closed = True
        self.peer.close()


class World:
    """Fake spawner plus a clock; ``plan(worker)`` configures every spawned worker."""

    def __init__(self, tmp_path: Path) -> None:
        self.clock = FakeClock()
        self.mirror = tmp_path / "run" / "held-keys.json"
        self.workers: list[FakeWorker] = []
        self.released: list[frozenset[Item]] = []
        self.release_error: Exception | None = None
        self.plan: Callable[[FakeWorker], None] = lambda _w: None
        self.step = 0.0
        self.hooks: dict[int, Callable[[], None]] = {}

    def release(self, items: frozenset[Item]) -> None:
        if self.release_error is not None:
            raise self.release_error
        self.released.append(items)

    def spawn(self, journal_fd: int) -> sv.Worker:
        peer = socket.socket(fileno=os.dup(journal_fd))
        index = len(self.workers)

        def on_poll(n: int) -> None:
            self.clock.now += self.step
            if index in self.hooks and n == 1:
                self.hooks[index]()
            worker.exit_plan(n)

        worker = _PlannedWorker(1000 + index, peer, on_poll)
        self.workers.append(worker)
        self.plan(worker)
        return worker

    def close_first_peer(self) -> None:
        self.workers[0].peer.close()

    def supervisor(self, **config: object) -> Supervisor:
        cfg = SupervisorConfig(tick_s=0.001, install_signals=False, **config)  # type: ignore[arg-type]
        return Supervisor(self.spawn, self.release, self.mirror, clock=self.clock, config=cfg)


class _PlannedWorker(FakeWorker):
    def __init__(self, pid: int, peer: socket.socket, on_poll: Callable[[int], None]) -> None:
        super().__init__(pid, peer, on_poll)
        self.exit_at: int | None = None
        self.exit_status = 0
        self.actions: dict[int, Callable[[], None]] = {}

    def exit_plan(self, n: int) -> None:
        if n in self.actions:
            self.actions[n]()
        if self.exit_at is not None and n >= self.exit_at and self.status is None:
            self.status = self.exit_status


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    w = World(tmp_path)
    yield w
    for worker in w.workers:
        worker.peer.close()


def _exits(worker: FakeWorker, at: int, status: int) -> None:
    assert isinstance(worker, _PlannedWorker)
    worker.exit_at = at
    worker.exit_status = status


# ---------------------------------------------------------------------------
# Loop logic with fake workers
# ---------------------------------------------------------------------------


def test_clean_worker_exit_ends_the_guardian_without_restart(world: World) -> None:
    def plan(w: FakeWorker) -> None:
        _exits(w, 2, 0)

    world.plan = plan
    assert world.supervisor().run() == EXIT_OK
    assert len(world.workers) == 1
    assert world.workers[0].closed
    assert world.released == []


def test_worker_killed_releases_and_the_guardian_exits_without_restart(world: World) -> None:
    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")
        _exits(w, 3, -signal.SIGKILL)

    world.plan = plan
    assert world.supervisor().run() == EXIT_WORKER_FAILED
    assert world.released == [frozenset({KEY38})]
    assert len(world.workers) == 1
    assert read_mirror(world.mirror).keys == frozenset()


def test_nonzero_worker_exit_is_a_failure(world: World) -> None:
    world.plan = lambda w: _exits(w, 1, 5)
    assert world.supervisor().run() == EXIT_WORKER_FAILED
    assert len(world.workers) == 1


def test_watchdog_kills_and_releases_and_the_guardian_exits(world: World) -> None:
    world.step = 0.5

    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")  # then it freezes: never exits by itself

    world.plan = plan
    assert world.supervisor(max_hold_ms=1500).run() == EXIT_WATCHDOG
    worker = world.workers[0]
    assert worker.killed
    assert worker.polls >= 4  # not killed before the key was held for 1.5 s of fake time
    assert world.released == [frozenset({KEY38})]
    assert len(world.workers) == 1


def test_watchdog_release_failure_is_reported_as_such(world: World) -> None:
    world.step = 2.0

    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")
        world.release_error = RuntimeError("x connection lost")

    world.plan = plan
    assert world.supervisor(max_hold_ms=1500).run() == EXIT_RELEASE_FAILED
    assert world.workers[0].killed
    assert read_mirror(world.mirror).keys == frozenset({38})


def test_watchdog_does_not_fire_before_the_limit(world: World) -> None:
    world.step = 0.1

    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")
        w.peer.sendall(b"UP key 38\n")
        _exits(w, 30, 0)

    world.plan = plan
    assert world.supervisor(max_hold_ms=1500).run() == EXIT_OK
    assert not world.workers[0].killed
    assert len(world.workers) == 1


def test_a_pollable_worker_descriptor_is_registered_and_unregistered(world: World) -> None:
    pipe_r, pipe_w = os.pipe()

    def plan(w: FakeWorker) -> None:
        w.fd = pipe_r
        os.write(pipe_w, b"x")  # makes the "worker" descriptor readable: only wakes the loop
        _exits(w, 3, 0)

    world.plan = plan
    try:
        assert world.supervisor().run() == EXIT_OK
    finally:
        os.close(pipe_r)
        os.close(pipe_w)


def test_second_signal_is_forwarded_too_without_moving_the_deadline(world: World) -> None:
    sup = world.supervisor()

    def plan(w: FakeWorker) -> None:
        assert isinstance(w, _PlannedWorker)
        w.obeys_signals = False

        def stop_twice() -> None:
            sup.request_stop(signal.SIGTERM)
            sup.request_stop(signal.SIGINT)

        w.actions[1] = stop_twice
        w.actions[3] = w.kill

    world.plan = plan
    assert sup.run() == EXIT_WORKER_FAILED
    assert world.workers[0].signals == [signal.SIGTERM, signal.SIGINT]


def test_signal_is_forwarded_and_ends_the_guardian(world: World) -> None:
    sup = world.supervisor()

    def plan(w: FakeWorker) -> None:
        assert isinstance(w, _PlannedWorker)
        w.actions[2] = lambda: sup.request_stop(signal.SIGTERM)

    world.plan = plan
    assert sup.run() == EXIT_OK
    assert world.workers[0].signals == [signal.SIGTERM]
    assert len(world.workers) == 1


def test_stuck_worker_is_killed_after_the_grace_period(world: World) -> None:
    world.step = 2.0
    sup = world.supervisor(shutdown_grace_s=5.0)

    def plan(w: FakeWorker) -> None:
        assert isinstance(w, _PlannedWorker)
        w.obeys_signals = False
        w.actions[1] = lambda: sup.request_stop(signal.SIGINT)

    world.plan = plan
    assert sup.run() == EXIT_WORKER_FAILED
    worker = world.workers[0]
    assert worker.signals == [signal.SIGINT]
    assert worker.killed
    assert worker.polls >= 4


def test_release_failure_at_worker_exit_gives_up_and_keeps_the_mirror(world: World) -> None:
    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")
        _exits(w, 3, -signal.SIGKILL)
        world.release_error = RuntimeError("x connection lost")

    world.plan = plan
    assert world.supervisor().run() == EXIT_RELEASE_FAILED
    assert len(world.workers) == 1
    assert read_mirror(world.mirror).keys == frozenset({38})  # next start can still release it


def test_release_failure_on_journal_eof_kills_the_worker_and_gives_up(world: World) -> None:
    def plan(w: FakeWorker) -> None:
        w.peer.sendall(b"DOWN key 38\n")
        world.release_error = RuntimeError("x connection lost")

    world.plan = plan
    world.hooks[0] = world.close_first_peer
    assert world.supervisor().run() == EXIT_RELEASE_FAILED
    assert world.workers[0].killed
    assert read_mirror(world.mirror).keys == frozenset({38})


def test_journal_eof_without_held_keys_leaves_the_worker_to_exit_on_its_own(
    world: World,
) -> None:
    def plan(w: FakeWorker) -> None:
        _exits(w, 6, 0)

    world.plan = plan
    world.hooks[0] = world.close_first_peer
    assert world.supervisor().run() == EXIT_OK
    assert not world.workers[0].killed
    assert world.released == []


def test_spawn_failure_propagates(world: World) -> None:
    def failing(_fd: int) -> sv.Worker:
        raise FileNotFoundError("no worker")

    sup = Supervisor(failing, world.release, world.mirror, clock=world.clock)
    with pytest.raises(FileNotFoundError):
        sup.run()


def test_unexpected_error_in_the_loop_still_kills_the_worker(world: World) -> None:
    def plan(w: FakeWorker) -> None:
        assert isinstance(w, _PlannedWorker)

        def boom() -> None:
            raise RuntimeError("bug")

        w.actions[2] = boom
        w.peer.sendall(b"DOWN key 38\n")

    world.plan = plan
    with pytest.raises(RuntimeError, match="bug"):
        world.supervisor().run()
    assert world.workers[0].killed
    assert world.released == [frozenset({KEY38})]


def test_real_signals_reach_the_worker_and_handlers_are_restored(world: World) -> None:
    before = {s: signal.getsignal(s) for s in sv.FORWARDED_SIGNALS}
    cfg = SupervisorConfig(tick_s=0.01)
    sup = Supervisor(world.spawn, world.release, world.mirror, config=cfg)
    timer = threading.Timer(0.1, os.kill, (os.getpid(), signal.SIGHUP))
    timer.start()
    try:
        assert sup.run() == EXIT_OK
    finally:
        timer.cancel()
    assert world.workers[0].signals == [signal.SIGHUP]
    assert {s: signal.getsignal(s) for s in sv.FORWARDED_SIGNALS} == before


# ---------------------------------------------------------------------------
# Real processes: ProcessSpawner / ProcessWorker
# ---------------------------------------------------------------------------


def _py(code: str) -> Callable[[int], list[str]]:
    return lambda fd: [sys.executable, "-c", code, str(fd)]


def test_spawner_hands_over_stdio_and_only_the_journal_fd() -> None:
    parent, child = socket.socketpair()
    stdin_r, stdin_w = os.pipe()
    stdout_r, stdout_w = os.pipe()
    code = (
        "import os, sys\n"
        "fd = int(sys.argv[1])\n"
        "extra = [f for f in range(3, 64) if f != fd and os.path.exists(f'/proc/self/fd/{f}')]\n"
        "data = os.read(0, 5)\n"
        "os.write(1, data)\n"
        "os.write(fd, b'journal')\n"
        "sys.exit(len(extra))\n"
    )
    spawner = ProcessSpawner(_py(code), stdin_fd=stdin_r, stdout_fd=stdout_w)
    try:
        os.write(stdin_w, b"hello")
        worker = spawner(child.fileno())
        assert not os.get_inheritable(child.fileno())
        for fd in (stdin_r, stdout_w):  # the guardian gave up its pipe ends (numbers may be reused)
            with contextlib.suppress(OSError):
                assert not stat.S_ISFIFO(os.fstat(fd).st_mode)
        assert worker.wait() == 0  # no inherited descriptors besides stdio and the journal
        assert os.read(stdout_r, 5) == b"hello"
        assert parent.recv(7) == b"journal"
        worker.close()
    finally:
        for fd in (stdin_w, stdout_r):
            os.close(fd)
        parent.close()
        child.close()


def test_spawner_replaces_standard_descriptors_with_devnull() -> None:
    parent, child = socket.socketpair()
    saved = os.dup(2)
    spawner = ProcessSpawner(_py("pass"), stdin_fd=2, stdout_fd=2)
    try:
        worker = spawner(child.fileno())
        assert os.readlink("/proc/self/fd/2") == os.devnull
        assert worker.wait() == 0
        worker.close()
    finally:
        os.dup2(saved, 2)
        os.close(saved)
        parent.close()
        child.close()


def test_spawn_failure_keeps_the_stdio_and_restores_the_flags() -> None:
    parent, child = socket.socketpair()
    stdin_r, stdin_w = os.pipe()
    spawner = ProcessSpawner(lambda _fd: ["/nonexistent/glasshand-worker"], stdin_fd=stdin_r)
    try:
        with pytest.raises(FileNotFoundError):
            spawner(child.fileno())
        assert not os.get_inheritable(child.fileno())
        os.fstat(stdin_r)  # still open
    finally:
        for fd in (stdin_r, stdin_w):
            os.close(fd)
        parent.close()
        child.close()


def test_default_worker_argv() -> None:
    assert worker_argv(7) == [
        sys.executable,
        "-P",
        "-m",
        "glasshand",
        "worker",
        "--journal-fd",
        "7",
    ]


def test_process_worker_lifecycle() -> None:
    parent, child = socket.socketpair()
    spawner = ProcessSpawner(
        _py("import time; time.sleep(30)"), stdin_fd=os.open(os.devnull, os.O_RDONLY)
    )
    try:
        worker = spawner(child.fileno())
        fileno = worker.fileno()
        assert fileno is not None
        assert worker.poll() is None
        assert select.select([fileno], [], [], 0)[0] == []
        worker.send_signal(signal.SIGTERM)
        assert worker.wait() == -signal.SIGTERM
        assert worker.poll() == -signal.SIGTERM  # cached
        assert worker.wait() == -signal.SIGTERM
        assert worker.pid > 0
        assert select.select([fileno], [], [], 1)[0] == [fileno]
        worker.kill()  # already reaped: must not signal a recycled pid
        worker.close()
        assert worker.fileno() is None
        worker.close()
    finally:
        parent.close()
        child.close()


def test_process_worker_reaped_elsewhere_counts_as_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    pid = os.posix_spawn(sys.executable, [sys.executable, "-c", "pass"], dict(os.environ))
    worker = ProcessWorker(pid)
    os.waitpid(pid, 0)
    assert worker.poll() == 1
    worker.close()
    # No pidfd support: poll()-based reaping still works.
    monkeypatch.setattr(os, "pidfd_open", _raise_oserror)
    pid = os.posix_spawn(sys.executable, [sys.executable, "-c", "raise SystemExit(4)"], os.environ)
    fallback = ProcessWorker(pid)
    assert fallback.fileno() is None
    assert fallback.wait() == 4


def _raise_oserror(_pid: int) -> int:
    raise OSError(errno.ENOSYS, "no pidfd")


# ---------------------------------------------------------------------------
# Worker-side helpers
# ---------------------------------------------------------------------------


def _get_pdeathsig() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    value = ctypes.c_int(-1)
    assert libc.prctl(2, ctypes.byref(value), 0, 0, 0) == 0  # PR_GET_PDEATHSIG
    return value.value


def test_parent_death_signal_is_set_and_parent_checked() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        assert set_parent_death_signal(signal.SIGTERM, os.getppid())
        assert _get_pdeathsig() == signal.SIGTERM
        assert not set_parent_death_signal(signal.SIGTERM, os.getppid() + 1)
        assert set_parent_death_signal(signal.SIGTERM)
    finally:
        libc.prctl(1, 0, 0, 0, 0)  # PR_SET_PDEATHSIG off for the test process


def test_parent_death_signal_reports_prctl_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeLibc:
        @staticmethod
        def prctl(*_args: int) -> int:
            return -1

    monkeypatch.setattr(ctypes, "CDLL", lambda *_a, **_k: FakeLibc())
    monkeypatch.setattr(ctypes, "get_errno", lambda: errno.EINVAL)
    with pytest.raises(OSError, match="Invalid argument"):
        set_parent_death_signal()


def test_worker_exits_after_releasing_when_the_journal_hangs_up() -> None:
    mine, guardian = socket.socketpair()
    calls: list[str] = []
    codes: list[int] = []
    done = threading.Event()

    def release() -> None:
        calls.append("release")

    def exit_fn(code: int) -> None:
        calls.append("exit")
        codes.append(code)
        done.set()

    try:
        thread = exit_on_guardian_eof(mine.fileno(), release, exit_fn)
        guardian.sendall(b"OK\n")  # an ack in flight must not look like a hang-up
        assert not done.wait(0.1)
        guardian.close()
        assert done.wait(2)
        thread.join(2)
        assert calls == ["release", "exit"]
        assert codes == [0]
    finally:
        mine.close()


def test_worker_still_exits_when_its_own_release_fails() -> None:
    mine, guardian = socket.socketpair()
    done = threading.Event()

    def release() -> None:
        raise RuntimeError("x gone")

    try:
        thread = exit_on_guardian_eof(mine.fileno(), release, lambda _code: done.set())
        guardian.close()
        assert done.wait(2)
        thread.join(2)
    finally:
        mine.close()


def test_journal_client_from_fd_round_trip() -> None:
    mine, guardian = socket.socketpair()
    received: list[bytes] = []

    def serve() -> None:
        received.append(guardian.recv(64))
        guardian.sendall(b"OK\n")

    thread = threading.Thread(target=serve)
    thread.start()
    try:
        client = journal_client_from_fd(os.dup(mine.fileno()))
        client.down_key(38)
        thread.join(2)
        assert received == [b"DOWN key 38\n"]
        client._conn.close()
    finally:
        mine.close()
        guardian.close()


# ---------------------------------------------------------------------------
# Guardian hooks: tick, state and release_held
# ---------------------------------------------------------------------------


def test_tick_runs_every_iteration_and_state_answers_the_journal(tmp_path: Path) -> None:
    world = World(tmp_path)
    ticks: list[int] = []
    replies: list[bytes] = []

    def plan(worker: FakeWorker) -> None:
        assert isinstance(worker, _PlannedWorker)
        worker.exit_at = 6
        worker.actions[1] = lambda: worker.peer.sendall(b"STATE\n")

        def read_reply() -> None:
            worker.peer.settimeout(2.0)
            replies.append(worker.peer.recv(64))

        worker.actions[3] = read_reply

    world.plan = plan
    cfg = SupervisorConfig(tick_s=0.001, install_signals=False)
    supervisor = Supervisor(
        world.spawn,
        world.release,
        world.mirror,
        clock=world.clock,
        config=cfg,
        state=lambda: GuardianState(stopped=True, user_active=False),
        tick=lambda: ticks.append(1),
    )
    assert supervisor.run() == EXIT_OK
    assert replies == [b"STATE 1 0\n"]
    assert len(ticks) >= 5


def test_release_held_from_tick(tmp_path: Path) -> None:
    world = World(tmp_path)
    results: list[bool] = []
    holder: list[Supervisor] = []

    def plan(worker: FakeWorker) -> None:
        assert isinstance(worker, _PlannedWorker)
        worker.exit_at = 8
        worker.actions[1] = lambda: worker.peer.sendall(b"DOWN key 38\n")

    def tick() -> None:
        if world.workers and world.workers[0].polls == 4:
            results.append(holder[0].release_held())

    world.plan = plan
    cfg = SupervisorConfig(tick_s=0.001, install_signals=False)
    supervisor = Supervisor(
        world.spawn, world.release, world.mirror, clock=world.clock, config=cfg, tick=tick
    )
    holder.append(supervisor)
    assert supervisor.run() == EXIT_OK
    assert results == [True]
    assert world.released[0] == frozenset({KEY38})
    assert read_mirror(world.mirror).keys == frozenset()


def test_release_held_without_worker_is_a_no_op(tmp_path: Path) -> None:
    world = World(tmp_path)
    assert world.supervisor().release_held() is True
