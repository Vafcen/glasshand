"""Guardian supervisor: starts the worker, serves the key journal and releases on any failure.

DESIGN.md §1.1 and THREAT_MODEL.md §5.1/§5.8. The guardian is the parent process:

* it starts the worker with ``posix_spawn`` (``python -P -m glasshand worker --journal-fd N``); the
  worker inherits stdin/stdout (the MCP stdio) and exactly one more descriptor, its end of the
  journal ``socketpair``. The guardian then gives up its own copies of stdin/stdout, so EOF on
  stdin reaches the worker only;
* it serves a :class:`~glasshand.guardian.journal.JournalServer` and reaps the worker (pidfd when
  available, ``waitpid(WNOHANG)`` on every tick otherwise);
* on worker exit of any kind it calls ``release_all()``, reaps the worker and the guardian
  exits. The worker is never restarted: a new worker would have no MCP stdio and the JSON-RPC
  session state is gone, so the MCP client restarts the whole server instead. Exit codes:
  ``EXIT_OK`` (0: worker exited 0, or ended by the signal forwarded to it), ``EXIT_WORKER_FAILED``
  (2: non-zero exit or killed by another signal), ``EXIT_WATCHDOG`` (3: a key was held longer than
  ``max_hold_ms``), ``EXIT_RELEASE_FAILED`` (4: the release callback failed, the mirror file
  still lists the keys);
* a key held longer than ``max_hold_ms`` means the worker is frozen: the worker is killed
  (SIGKILL) first so it cannot press anything else, then everything is released;
* SIGTERM/SIGINT/SIGHUP are forwarded to the worker (SIGKILL after a grace period) and the
  guardian exits once it is gone;
* the guardian's own watchers (stop hotkey, stop file, user activity) run in the optional
  ``tick`` callback, once per loop iteration on the loop's thread, and their state reaches the
  worker through the ``state`` callback answering the journal's ``STATE`` requests.
  ``release_held()`` releases the journaled keys on demand (emergency stop).

The actual X release is an injected callback. Nothing here touches X11. The worker side helpers
(``set_parent_death_signal``, ``exit_on_guardian_eof``, ``journal_client_from_fd``) are at the
bottom of the module.
"""

import contextlib
import ctypes
import os
import select
import selectors
import signal
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Protocol

from glasshand.guardian.journal import (
    IDLE_STATE,
    Connection,
    GuardianState,
    Item,
    JournalClient,
    JournalServer,
)

DEFAULT_MAX_HOLD_MS = 1500.0
DEFAULT_SHUTDOWN_GRACE_S = 5.0
DEFAULT_TICK_S = 0.02

EXIT_OK = 0
EXIT_WORKER_FAILED = 2
EXIT_WATCHDOG = 3
EXIT_RELEASE_FAILED = 4

FORWARDED_SIGNALS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)

_PR_SET_PDEATHSIG = 1
_UNKNOWN_EXIT_CODE = 1


# ---------------------------------------------------------------------------
# Worker processes
# ---------------------------------------------------------------------------


class Worker(Protocol):
    """A running worker as the supervisor sees it."""

    @property
    def pid(self) -> int: ...

    def fileno(self) -> int | None:
        """A descriptor that becomes readable when the worker exits, or None."""

    def poll(self) -> int | None:
        """Reap without blocking. Exit code once exited (negative: killed by that signal)."""

    def wait(self) -> int:
        """Block until the worker has exited and return its exit code."""

    def send_signal(self, signum: int) -> None:
        """Send ``signum``; a worker that is already gone is not an error."""

    def kill(self) -> None:
        """Send SIGKILL; a worker that is already gone is not an error."""

    def close(self) -> None:
        """Release the descriptors held for this worker."""


Spawn = Callable[[int], Worker]
"""Start a worker that inherits the given journal descriptor (the worker end of the pair)."""


class ProcessWorker:
    """A child process started with ``posix_spawn`` (uses a pidfd when the kernel has one)."""

    def __init__(self, pid: int) -> None:
        self._pid = pid
        self._status: int | None = None
        self._pidfd: int | None
        try:
            self._pidfd = os.pidfd_open(pid)
        except (AttributeError, OSError):
            self._pidfd = None

    @property
    def pid(self) -> int:
        return self._pid

    def fileno(self) -> int | None:
        return self._pidfd

    def poll(self) -> int | None:
        if self._status is None:
            self._reap(os.WNOHANG)
        return self._status

    def wait(self) -> int:
        if self._status is None:
            self._reap(0)
        assert self._status is not None  # noqa: S101  # a blocking reap always sets it
        return self._status

    def _reap(self, flags: int) -> None:
        try:
            pid, raw = os.waitpid(self._pid, flags)
        except ChildProcessError:
            self._status = _UNKNOWN_EXIT_CODE  # reaped elsewhere: treat as a crash
            return
        if pid != 0:
            self._status = os.waitstatus_to_exitcode(raw)

    def send_signal(self, signum: int) -> None:
        if self._status is None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(self._pid, signum)

    def kill(self) -> None:
        self.send_signal(signal.SIGKILL)

    def close(self) -> None:
        if self._pidfd is not None:
            os.close(self._pidfd)
            self._pidfd = None


def worker_argv(journal_fd: int) -> list[str]:
    """The default worker command line.

    ``-P`` keeps the working directory out of ``sys.path``: an MCP client starts the bridge in
    whatever project it has open, and a module there named like one of ours must not be loaded.
    """
    return [sys.executable, "-P", "-m", "glasshand", "worker", "--journal-fd", str(journal_fd)]


class ProcessSpawner:
    """``posix_spawn`` the worker; hand over stdin/stdout once, then give up the guardian's copies.

    The worker gets ``stdin_fd``/``stdout_fd`` as its stdin/stdout and the spawner then closes
    them (descriptors 0-2 are replaced by ``/dev/null`` instead, so that no later descriptor can
    take their number). Single use: there is no second worker. stderr is inherited. Only the
    journal descriptor is made inheritable, and only for the spawn.
    """

    def __init__(
        self,
        argv: Callable[[int], Sequence[str]] = worker_argv,
        env: Mapping[str, str] | None = None,
        stdin_fd: int = 0,
        stdout_fd: int = 1,
    ) -> None:
        self._argv = argv
        self._env = dict(os.environ) if env is None else dict(env)
        self._stdin_fd = stdin_fd
        self._stdout_fd = stdout_fd

    def __call__(self, journal_fd: int) -> Worker:
        argv = list(self._argv(journal_fd))
        actions = [
            (os.POSIX_SPAWN_DUP2, self._stdin_fd, 0),
            (os.POSIX_SPAWN_DUP2, self._stdout_fd, 1),
        ]
        os.set_inheritable(journal_fd, True)
        try:
            pid = os.posix_spawn(argv[0], argv, self._env, file_actions=actions)
        finally:
            os.set_inheritable(journal_fd, False)
        self._give_up_stdio()
        return ProcessWorker(pid)

    def _give_up_stdio(self) -> None:
        devnull = os.open(os.devnull, os.O_RDWR | os.O_CLOEXEC)
        try:
            for fd in {self._stdin_fd, self._stdout_fd}:
                if fd <= 2:  # noqa: PLR2004  # keep 0-2 occupied
                    os.dup2(devnull, fd)
                else:
                    os.close(fd)
        finally:
            os.close(devnull)


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SupervisorConfig:
    """Tuning knobs of the guardian loop."""

    max_hold_ms: float = DEFAULT_MAX_HOLD_MS
    shutdown_grace_s: float = DEFAULT_SHUTDOWN_GRACE_S
    tick_s: float = DEFAULT_TICK_S
    install_signals: bool = True


class Supervisor:
    """The guardian main loop. ``run()`` returns the guardian's exit code."""

    def __init__(  # noqa: PLR0913 - the two hooks are keyword-only and optional
        self,
        spawn: Spawn,
        release: Callable[[frozenset[Item]], None],
        mirror_path: Path,
        clock: Callable[[], float] = time.monotonic,
        config: SupervisorConfig = SupervisorConfig(),
        *,
        state: Callable[[], GuardianState] = lambda: IDLE_STATE,
        tick: Callable[[], None] | None = None,
    ) -> None:
        self._spawn = spawn
        self._release = release
        self._mirror_path = mirror_path
        self._config = config
        self._clock = clock
        self._state = state
        self._tick = tick
        self._pending_signals: list[int] = []
        self._stopping = False
        self._forwarded: set[int] = set()
        self._stop_deadline = 0.0
        self._worker: Worker | None = None
        self._server: JournalServer | None = None
        self._conn: Connection | None = None
        self._journal_fd: int | None = None
        self._selector: selectors.BaseSelector | None = None

    # -- public -------------------------------------------------------------

    def request_stop(self, signum: int) -> None:
        """Ask the guardian to forward ``signum`` to the worker and exit (signal handlers)."""
        self._pending_signals.append(signum)

    def release_held(self) -> bool:
        """Release every journaled key and button now. False if the release callback failed.

        Call it from ``tick`` (the loop's thread). The keys stay journaled when it fails.
        """
        return self._release_safely()

    def run(self) -> int:
        """Run until the worker ends cleanly, a stop is requested or giving up. Exit code."""
        with self._signal_handlers(), selectors.DefaultSelector() as selector:
            self._selector = selector
            try:
                self._start_worker()
                while True:
                    code = self._step()
                    if code is not None:
                        return code
            finally:
                self._cleanup()
                self._selector = None

    # -- loop ---------------------------------------------------------------

    def _step(self) -> int | None:
        assert self._selector is not None  # noqa: S101  # set by run()
        assert self._worker is not None  # noqa: S101
        for key, _ in self._selector.select(self._config.tick_s):
            if key.data == "journal" and not self._serve_journal():
                return self._abort_release_failed()
        if self._tick is not None:
            self._tick()
        self._forward_signals()
        worker = self._worker
        status = worker.poll()
        if status is not None:
            return self._worker_exited(status)
        now = self._clock()
        if self._stopping:
            if now >= self._stop_deadline:
                worker.kill()  # ignores the forwarded signal: do not wait for it forever
        elif self._server is not None and self._server.overdue(now, self._config.max_hold_ms):
            self._log("a key was held too long: killing the worker")
            worker.kill()
            self._release_safely()  # may fail; _worker_exited retries once
            return self._worker_exited(worker.wait(), watchdog=True)
        return None

    def _serve_journal(self) -> bool:
        """Serve one readable event. False when releasing failed (the keys are still held)."""
        assert self._server is not None  # noqa: S101
        try:
            alive = self._server.on_readable()
        except Exception as exc:  # the release callback may raise anything
            self._log(f"release failed: {exc!r}")
            return False
        if not alive:
            self._unregister_journal()
        return True

    def _forward_signals(self) -> None:
        assert self._worker is not None  # noqa: S101
        while self._pending_signals:
            signum = self._pending_signals.pop(0)
            if not self._stopping:
                self._stopping = True
                self._stop_deadline = self._clock() + self._config.shutdown_grace_s
            self._forwarded.add(signum)
            self._worker.send_signal(signum)

    def _worker_exited(self, status: int, *, watchdog: bool = False) -> int:
        released = self._release_safely()
        self._teardown_worker()
        if not released:
            self._log("giving up: the held keys could not be released")
            return EXIT_RELEASE_FAILED
        if watchdog:
            return EXIT_WATCHDOG
        if status == 0 or -status in self._forwarded:
            return EXIT_OK
        self._log(f"worker exited with status {status}")
        return EXIT_WORKER_FAILED

    def _abort_release_failed(self) -> int:
        """Releasing failed in the journal session: stop the worker, keep the mirror, give up."""
        self._log("giving up: the held keys could not be released")
        assert self._worker is not None  # noqa: S101
        self._worker.kill()
        self._worker.wait()
        self._teardown_worker()
        return EXIT_RELEASE_FAILED

    # -- worker lifecycle -----------------------------------------------------

    def _start_worker(self) -> None:
        assert self._selector is not None  # noqa: S101
        parent, child = socket.socketpair()
        try:
            worker = self._spawn(child.fileno())
        except BaseException:
            parent.close()
            raise
        finally:
            child.close()
        self._worker = worker
        self._conn = parent
        self._server = JournalServer(
            parent, self._mirror_path, self._release, self._clock, self._state
        )
        self._journal_fd = parent.fileno()
        self._selector.register(self._journal_fd, selectors.EVENT_READ, "journal")
        pidfd = worker.fileno()
        if pidfd is not None:
            self._selector.register(pidfd, selectors.EVENT_READ, "worker")

    def _unregister_journal(self) -> None:
        fd, self._journal_fd = self._journal_fd, None
        if fd is not None and self._selector is not None:
            with contextlib.suppress(KeyError, ValueError):
                self._selector.unregister(fd)

    def _teardown_worker(self) -> None:
        """Forget the current worker (already reaped) and its journal connection."""
        self._unregister_journal()
        worker, self._worker = self._worker, None
        if worker is not None:
            pidfd = worker.fileno()
            if pidfd is not None and self._selector is not None:
                with contextlib.suppress(KeyError, ValueError):
                    self._selector.unregister(pidfd)
            worker.close()
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()
        self._server = None

    def _release_safely(self) -> bool:
        """``release_all()``; False if the release callback failed (the keys stay journaled)."""
        if self._server is None:
            return True
        try:
            self._server.release_all()
        except Exception as exc:  # the release callback may raise anything
            self._log(f"release failed: {exc!r}")
            return False
        return True

    def _cleanup(self) -> None:
        """Last resort on every way out of ``run``: no worker survives the guardian."""
        worker = self._worker
        if worker is not None and worker.poll() is None:
            worker.kill()
            worker.wait()
        self._release_safely()
        self._teardown_worker()

    # -- plumbing -------------------------------------------------------------

    def _on_signal(self, signum: int, _frame: FrameType | None) -> None:
        self.request_stop(signum)

    @contextlib.contextmanager
    def _signal_handlers(self) -> Iterator[None]:
        if not self._config.install_signals:
            yield
            return
        previous = {sig: signal.signal(sig, self._on_signal) for sig in FORWARDED_SIGNALS}
        try:
            yield
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    @staticmethod
    def _log(message: str) -> None:
        sys.stderr.write(f"glasshand guardian: {message}\n")


# ---------------------------------------------------------------------------
# Worker side helpers
# ---------------------------------------------------------------------------


def set_parent_death_signal(
    signum: int = signal.SIGTERM, expected_parent: int | None = None
) -> bool:
    """``prctl(PR_SET_PDEATHSIG, signum)`` (Linux). Returns False if the parent is already gone.

    Pass the guardian's pid as ``expected_parent`` to close the race where the guardian died
    before the call. The signal fires when the *thread* that spawned the worker dies, so the
    guardian spawns from its main thread. Raises ``OSError`` if the call fails.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_PDEATHSIG, int(signum), 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return expected_parent is None or os.getppid() == expected_parent


def exit_on_guardian_eof(
    journal_fd: int,
    release: Callable[[], None],
    exit_fn: Callable[[int], None] = os._exit,
) -> threading.Thread:
    """Start a thread that waits for the guardian to hang up the journal, then exits.

    It only polls for hang-up (``POLLRDHUP``), so it never consumes the acks the journal client
    waits for. On hang-up it calls ``release`` (the worker releases its own held keys, errors
    are ignored) and then ``exit_fn(0)``. Pair it with :func:`set_parent_death_signal`.
    """

    def watch() -> None:
        poller = select.poll()
        poller.register(journal_fd, select.POLLRDHUP)
        poller.poll()  # POLLHUP and POLLERR are always reported
        try:
            with contextlib.suppress(Exception):
                release()
        finally:
            exit_fn(0)

    thread = threading.Thread(target=watch, name="glasshand-guardian-watch", daemon=True)
    thread.start()
    return thread


def journal_client_from_fd(journal_fd: int, ack_timeout_ms: float = 500.0) -> JournalClient:
    """Wrap the inherited journal descriptor in a :class:`JournalClient` (takes ownership)."""
    conn = socket.fromfd(journal_fd, socket.AF_UNIX, socket.SOCK_STREAM)
    os.close(journal_fd)
    return JournalClient(conn, ack_timeout_ms)
