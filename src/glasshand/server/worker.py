"""Worker entry point: ``glasshand worker --journal-fd N --display :N`` (DESIGN.md §1.1).

Internal: only the guardian starts it (``guardian/serve.py``). In order, it:

1. installs the no-network guard;
2. refuses to run unless ``--journal-fd`` is an inherited, connected ``AF_UNIX`` stream socket
   and ``--display`` is a local display (it never reads ``DISPLAY``);
3. sets ``PR_SET_PDEATHSIG`` (SIGTERM);
4. wires the real services into :class:`~glasshand.server.app.App` (configuration, its own X
   connection, the ``JournalClient`` on the inherited socket);
5. turns SIGTERM/SIGINT/SIGHUP into ``SystemExit`` raised in the main thread, so a running step's
   ``finally`` blocks release every key before the process ends, and starts the journal hang-up
   watcher: if the guardian dies, the worker releases everything over a fresh X connection and
   exits;
6. serves MCP over stdio.

When serving ends (stdin closed, or a signal), the process leaves with ``os._exit``: threads
blocked on stdin must not keep a dead worker alive, because the guardian releases the journaled
keys only once the worker has exited.
"""

import asyncio
import contextlib
import logging
import os
import signal
import socket
import stat
import sys
import time
from collections.abc import Callable, Sequence
from io import BytesIO
from types import FrameType
from typing import Final, NoReturn, Protocol

from PIL import Image

from glasshand.a11y.actions import ElementOps
from glasshand.a11y.bus import A11yBus
from glasshand.a11y.element import Extents, read_extents
from glasshand.a11y.ids import ObjectRef
from glasshand.a11y.sensitive import make_classifier
from glasshand.a11y.tree import A11yTree, read_tree
from glasshand.config import Config, ConfigError, load_config
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.guardian.cleanup import release_everything
from glasshand.guardian.journal import (
    Connection,
    JournalClient,
    JournalError,
    default_mirror_path,
)
from glasshand.guardian.serve import LOCAL_DISPLAY_RE
from glasshand.guardian.stopfile import StopFileError, stop_file_path
from glasshand.guardian.supervisor import exit_on_guardian_eof, set_parent_death_signal
from glasshand.input.keyboard import Keyboard
from glasshand.input.pointer import Pointer
from glasshand.security import nonet
from glasshand.security.audit import AuditLog, SecurityEvent
from glasshand.security.ratelimit import RateLimiter
from glasshand.server.app import App, Services, is_allowed_window, rate_limits, serve_stdio
from glasshand.server.changes import Thumbnail
from glasshand.server.launch import Launcher
from glasshand.x11.capture import Screenshots
from glasshand.x11.connection import XConnection, XConnectionError
from glasshand.x11.monitors import MonitorLayout, MonitorWatcher
from glasshand.x11.windows import WindowSnapshot, WindowTracker, screen_locked

_LOG = logging.getLogger(__name__)

EXIT_SETUP_FAILED: Final = 2
EXIT_GUARDIAN_GONE: Final = 1
THUMBNAIL_SIDE: Final = 256
JOURNAL_ACK_TIMEOUT_MS: Final = 500.0
HANDLED_SIGNALS: Final = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)


class WorkerSetupError(Exception):
    """The worker was started without what it needs; it must not run."""


class JournalSocket(Connection, Protocol):
    """The adopted journal socket: a journal connection with a descriptor to watch."""

    def fileno(self) -> int: ...


def adopt_journal_fd(fd: int) -> JournalSocket:
    """Take ownership of the inherited journal descriptor; refuse anything but a Unix stream."""
    if fd <= 2:  # noqa: PLR2004 - 0-2 are stdio, never the journal
        msg = f"--journal-fd {fd} is a standard stream, not the inherited journal socket"
        raise WorkerSetupError(msg)
    try:
        mode = os.fstat(fd).st_mode
    except OSError as exc:
        msg = f"--journal-fd {fd} is not an open descriptor"
        raise WorkerSetupError(msg) from exc
    if not stat.S_ISSOCK(mode):
        msg = f"--journal-fd {fd} is not a socket"
        raise WorkerSetupError(msg)
    sock = socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        domain = sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN)
        kind = sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
        if domain != socket.AF_UNIX or kind != socket.SOCK_STREAM:
            msg = f"--journal-fd {fd} is not a Unix stream socket"
            raise WorkerSetupError(msg)
        sock.getpeername()  # raises if it is not connected
    except OSError as exc:
        sock.close()
        msg = f"--journal-fd {fd} is not a connected socket"
        raise WorkerSetupError(msg) from exc
    except WorkerSetupError:
        sock.close()
        raise
    os.close(fd)
    return sock


class XDesktop:
    """``app.Desktop`` over one X connection; windows come in stacking order."""

    def __init__(self, conn: XConnection, monitors: MonitorWatcher, tracker: WindowTracker) -> None:
        self._conn = conn
        self._monitors = monitors
        self._tracker = tracker

    def layout(self) -> MonitorLayout:
        self._monitors.poll()
        return self._monitors.layout

    def windows(self) -> tuple[WindowSnapshot, ...]:
        listed = self._tracker.list_windows(self.layout())
        order = {xid: index for index, xid in enumerate(self._conn.client_list_stacking())}
        return tuple(sorted(listed, key=lambda w: order.get(w.xid, -1)))

    def focused(self) -> WindowSnapshot | None:
        return self._tracker.active_window(self.layout())

    def active_xid(self) -> int | None:
        return self._conn.active_window()

    def top_level_at(self, x: int, y: int) -> int | None:
        return self._conn.top_level_at(x, y)

    def top_level_of(self, window: WindowSnapshot) -> int | None:
        return self._conn.top_level_of(window.xid)

    def input_taken(self, window: WindowSnapshot) -> bool:
        if not self._conn.input_grabbed():
            return False
        pid = window.info.xres_pid
        return pid is None or not self._conn.menu_open(pid)

    def title(self, window: WindowSnapshot) -> str | None:
        return self._tracker.title_of(window)

    def activate(self, window_id: str) -> None:
        self._tracker.activate(window_id)


def thumbnail_of(shots: Screenshots, monitor: str) -> Thumbnail:
    """A masked grayscale thumbnail of ``monitor`` for the change summary.

    ``shots`` must be a ``Screenshots`` of its own, so thumbnails never take an ``s`` id.
    """
    shot = shots.capture(monitor=monitor, max_side=THUMBNAIL_SIDE, gray=True)
    image = Image.open(BytesIO(shot.png))
    image.load()
    meta = shot.meta
    return Thumbnail(image.convert("L"), (meta.origin_x, meta.origin_y), 1 / meta.scale)


def build_app(
    config: Config,
    conn: XConnection,
    journal: JournalClient,
    display: str,
    notices: Sequence[str],
) -> App:
    """Wire the real services for one X connection and journal."""
    desktop = XDesktop(conn, MonitorWatcher(conn), WindowTracker(conn))

    def allow(window: WindowSnapshot) -> bool:
        return is_allowed_window(config, window)

    def screenshots() -> Screenshots:
        return Screenshots(
            conn, desktop.layout, lambda _l: desktop.windows(), lambda _l: desktop.focused(), allow
        )

    thumbs = screenshots()
    audit = AuditLog()

    def tripwire() -> None:
        audit.record_security(SecurityEvent.TRIPWIRE, "a11y", result=ErrorCode.A11Y_UNAVAILABLE)

    a11y = A11yBus(config.limits.atspi_call_timeout_s, on_trip=tripwire)

    async def tree_of(window: WindowSnapshot, title: str | None) -> A11yTree:
        return await read_tree(
            a11y,
            window,
            title=title,
            view_timeout_s=config.limits.view_timeout_s,
            secret_labels=config.policy.extra_sensitive_patterns,
        )

    async def extents_of(ref: ObjectRef, relative: bool) -> Extents | None:
        return await read_extents(a11y, ref, relative)

    services = Services(
        config=config,
        desktop=desktop,
        keyboard=Keyboard(conn, journal),
        pointer=Pointer(conn, journal, desktop.layout),
        screenshots=screenshots(),
        thumbnail=lambda monitor: thumbnail_of(thumbs, monitor),
        guardian=journal,
        launcher=Launcher(display, os.environ),
        audit=audit,
        limiter=RateLimiter(rate_limits(config.limits)),
        stop_file=stop_file_path(),
        screen_locked=screen_locked,
        clock=time.monotonic,
        sleep=time.sleep,
        notices=tuple(notices),
        a11y=a11y,
        # The same bus: a tripped bus gives None verdicts.
        classify_focus=make_classifier(a11y, config.policy.extra_sensitive_patterns, desktop.title),
        read_tree=tree_of,
        read_extents=extents_of,
        elements=ElementOps(a11y),
    )
    return App(services)


def _raise_exit(signum: int, _frame: FrameType | None) -> None:
    raise SystemExit(128 + signum)


def _release_on_guardian_loss(display: str) -> Callable[[], None]:
    """The hang-up watcher's release: a fresh X connection, never the main thread's."""

    def release() -> None:
        with XConnection.open(display) as conn:
            release_everything(conn, default_mirror_path())

    return release


def _exit_now(code: int) -> NoReturn:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.flush()
    os._exit(code)


def run_worker(
    journal_fd: int,
    display: str,
    notices: Sequence[str] = (),
    *,
    exit_fn: Callable[[int], NoReturn] = _exit_now,
) -> int:
    """Run the worker; on success this never returns (``exit_fn``). Setup errors return a code."""
    nonet.install()
    if not LOCAL_DISPLAY_RE.fullmatch(display):
        return _setup_failed(f"--display must be a local display such as ':0', got {display!r}")
    try:
        sock = adopt_journal_fd(journal_fd)
    except WorkerSetupError as exc:
        return _setup_failed(str(exc))
    if not set_parent_death_signal(signal.SIGTERM, os.getppid()):
        sock.close()
        return EXIT_GUARDIAN_GONE
    journal = JournalClient(sock, JOURNAL_ACK_TIMEOUT_MS)
    try:
        app, conn = _setup(display, journal, notices)
    except (ConfigError, XConnectionError, GlasshandError, JournalError, StopFileError) as exc:
        sock.close()
        return _setup_failed(str(exc))
    # Nothing can be pressed before this point, so the watcher starts only now: a setup failure
    # above can still close the socket without the watcher taking it for a guardian hang-up.
    for signum in HANDLED_SIGNALS:
        signal.signal(signum, _raise_exit)
    exit_on_guardian_eof(sock.fileno(), _release_on_guardian_loss(display))
    exit_fn(_serve(app, conn))


def _setup(display: str, journal: JournalClient, notices: Sequence[str]) -> tuple[App, XConnection]:
    config = load_config()
    conn = XConnection.open(display, timeout_s=config.limits.x_request_timeout_s)
    try:
        return build_app(config, conn, journal, display, notices), conn
    except BaseException:
        conn.close()
        raise


def _serve(app: App, conn: XConnection) -> int:
    """Serve until stdin closes or a signal ends it; return the exit code.

    ``run_until_complete`` instead of ``asyncio.run``: on a signal the latter would cancel the
    remaining tasks and wait for them, and the stdin reader thread never finishes, so the worker
    would hang instead of exiting (the caller leaves with ``os._exit``).
    """
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(serve_stdio(app))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1
    except Exception:
        _LOG.exception("the MCP server failed")
        return 1
    finally:
        conn.close()
        loop.close()  # does not wait for the pending tasks
    return 0


def _setup_failed(message: str) -> int:
    sys.stderr.write(f"glasshand worker: refusing to run: {message}\n")
    return EXIT_SETUP_FAILED
