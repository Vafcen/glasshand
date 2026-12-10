"""Unit tests for server/worker.py: fd adoption, desktop facade, wiring and the run/exit path.

Nothing here opens an X connection or runs the MCP server for real: every outside dependency is
replaced. The real path is covered by the Xvfb end-to-end tests.
"""

import asyncio
import contextlib
import json
import os
import signal
import socket
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest
from PIL import Image

from glasshand.a11y.bus import A11yBus
from glasshand.config import AppConfig, Config, ConfigError
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security import nonet
from glasshand.security.policy import WindowInfo
from glasshand.server import worker as worker_mod
from glasshand.server.app import App
from glasshand.server.worker import (
    WorkerSetupError,
    XDesktop,
    adopt_journal_fd,
    build_app,
    run_worker,
    thumbnail_of,
)
from glasshand.x11.capture import Screenshot, ScreenshotMeta
from glasshand.x11.connection import Geometry, MonitorInfo, XConnection, XConnectionError
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowSnapshot

LAYOUT = MonitorLayout.build(
    (MonitorInfo("DP-0", True, 0, 0, 1280, 800),), Geometry(0, 0, 1280, 800)
)


def snap(wid: str, xid: int) -> WindowSnapshot:
    info = WindowInfo("gedit", "gedit", "/usr/bin/gedit", 5, None)
    return WindowSnapshot(wid, xid, info, Geometry(0, 0, 10, 10), "m1", False)


# --------------------------------------------------------------------------------------------
# adopt_journal_fd
# --------------------------------------------------------------------------------------------


def test_adopts_a_connected_unix_stream_socket() -> None:
    mine, theirs = socket.socketpair()
    fd = os.dup(theirs.fileno())
    theirs.close()
    sock = adopt_journal_fd(fd)
    try:
        with pytest.raises(OSError):
            os.fstat(fd)  # ownership moved to the returned socket
        sock.sendall(b"x")
        assert mine.recv(1) == b"x"
    finally:
        sock.close()
        mine.close()


@pytest.mark.parametrize("fd", [0, 1, 2])
def test_refuses_stdio(fd: int) -> None:
    with pytest.raises(WorkerSetupError, match="standard stream"):
        adopt_journal_fd(fd)


def test_refuses_a_closed_descriptor() -> None:
    read, write = os.pipe()
    os.close(read)
    os.close(write)
    with pytest.raises(WorkerSetupError, match="not an open descriptor"):
        adopt_journal_fd(read)


def test_refuses_a_pipe() -> None:
    read, write = os.pipe()
    try:
        with pytest.raises(WorkerSetupError, match="not a socket"):
            adopt_journal_fd(read)
    finally:
        os.close(read)
        os.close(write)


def test_refuses_a_datagram_socket() -> None:
    first, second = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        with pytest.raises(WorkerSetupError, match="not a Unix stream socket"):
            adopt_journal_fd(first.fileno())
        first.getsockname()  # still open: a refused descriptor is not closed
    finally:
        first.close()
        second.close()


def test_refuses_an_unconnected_socket() -> None:
    lonely = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with pytest.raises(WorkerSetupError, match="not a connected socket"):
            adopt_journal_fd(lonely.fileno())
    finally:
        lonely.close()


# --------------------------------------------------------------------------------------------
# XDesktop and thumbnails
# --------------------------------------------------------------------------------------------


@dataclass
class FakeConn:
    stacking: tuple[int, ...] = ()
    active: int | None = None
    closed: bool = False

    def client_list_stacking(self) -> tuple[int, ...]:
        return self.stacking

    def active_window(self) -> int | None:
        return self.active

    def close(self) -> None:
        self.closed = True


@dataclass
class FakeWatcher:
    polls: int = 0
    layout: MonitorLayout = LAYOUT

    def poll(self) -> bool:
        self.polls += 1
        return False


@dataclass
class FakeTracker:
    listed: tuple[WindowSnapshot, ...] = ()
    active: WindowSnapshot | None = None
    activated: list[str] = field(default_factory=list)

    def list_windows(self, layout: MonitorLayout) -> tuple[WindowSnapshot, ...]:
        return self.listed

    def active_window(self, layout: MonitorLayout) -> WindowSnapshot | None:
        return self.active

    def title_of(self, window: WindowSnapshot) -> str | None:
        return f"title of {window.id}"

    def activate(self, window_id: str) -> None:
        self.activated.append(window_id)


def test_xdesktop_orders_windows_by_stacking() -> None:
    conn = FakeConn(stacking=(30, 10), active=10)
    watcher = FakeWatcher()
    a, b, c = snap("w1", 10), snap("w2", 20), snap("w3", 30)
    tracker = FakeTracker(listed=(a, b, c), active=a)
    desktop = XDesktop(conn, watcher, tracker)  # type: ignore[arg-type]
    assert desktop.layout() is LAYOUT
    assert [w.id for w in desktop.windows()] == ["w2", "w3", "w1"]  # unknown first (bottom)
    assert desktop.focused() == a
    assert desktop.active_xid() == 10
    assert desktop.title(b) == "title of w2"
    desktop.activate("w3")
    assert tracker.activated == ["w3"]
    assert watcher.polls == 3


@pytest.mark.parametrize(
    ("grabbed", "pid", "menu_of", "taken"),
    [
        (False, 7, None, False),
        (True, 7, None, True),  # the shell is modal
        (True, 7, 7, False),  # a menu of the window's own application
        (True, 7, 8, True),  # a menu of another one
        (True, None, None, True),
    ],
)
def test_xdesktop_input_taken(
    grabbed: bool, pid: int | None, menu_of: int | None, taken: bool
) -> None:
    conn = SimpleNamespace(input_grabbed=lambda: grabbed, menu_open=lambda p: p == menu_of)
    desktop = XDesktop(conn, FakeWatcher(), FakeTracker())  # type: ignore[arg-type]
    window = replace(snap("w1", 10), info=WindowInfo("a", "A", "/usr/bin/a", pid, pid))
    assert desktop.input_taken(window) is taken


def png(width: int, height: int) -> bytes:
    buffer = BytesIO()
    Image.new("RGB", (width, height), (200, 10, 10)).save(buffer, format="PNG")
    return buffer.getvalue()


class FakeShots:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def capture(self, **kwargs: Any) -> Screenshot:
        self.calls.append(kwargs)
        meta = ScreenshotMeta("s9", "m2", 315, 1440, 1920, 1080, 256, 144)
        return Screenshot(meta, png(256, 144))


def test_thumbnail_of() -> None:
    shots = FakeShots()
    thumb = thumbnail_of(shots, "m2")  # type: ignore[arg-type]
    assert shots.calls == [{"monitor": "m2", "max_side": 256, "gray": True}]
    assert thumb.image.mode == "L"
    assert thumb.image.size == (256, 144)
    assert thumb.origin == (315, 1440)
    assert thumb.scale == 7.5


# --------------------------------------------------------------------------------------------
# build_app
# --------------------------------------------------------------------------------------------


def test_build_app_wires_real_services(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    allowed, other = snap("w1", 10), snap("w2", 20)
    other = WindowSnapshot(
        "w2",
        20,
        WindowInfo("xterm", "XTerm", "/usr/bin/xterm", 6, None),
        other.geometry,
        "m1",
        True,
    )
    tracker = FakeTracker(listed=(allowed, other), active=other)
    monkeypatch.setattr(worker_mod, "MonitorWatcher", lambda _conn: FakeWatcher())
    monkeypatch.setattr(worker_mod, "WindowTracker", lambda _conn: tracker)
    captured: list[str] = []
    monkeypatch.setattr(worker_mod, "thumbnail_of", lambda _shots, m: captured.append(m))
    config = Config(apps=(AppConfig("gedit", "gedit", "/usr/bin/gedit", ("/usr/bin/gedit",)),))
    app = build_app(config, FakeConn(), object(), ":7", ["a notice"])  # type: ignore[arg-type]
    assert isinstance(app, App)
    services = app._s
    assert services.notices == ("a notice",)
    assert isinstance(services.a11y, A11yBus)
    trip = services.a11y._on_trip  # the tripwire's audit callback
    assert trip is not None
    trip()
    line = json.loads(services.audit.path.read_text().splitlines()[-1])
    assert (line["level"], line["event"], line["result"]) == (
        "security",
        "tripwire",
        "A11Y_UNAVAILABLE",
    )
    # The classifier reads over that same bus; once it is tripped it answers None, sending nothing.
    assert services.classify_focus is not None
    bus = services.a11y

    async def never_send(*_args: object) -> None:
        raise AssertionError("a tripped bus must not send")

    monkeypatch.setattr(bus, "_send", never_send)
    classify = services.classify_focus

    async def tripped_verdict() -> object:
        bus._latch("screen reader on", "test")
        return await classify(allowed)

    assert asyncio.run(tripped_verdict()) is None
    assert services.stop_file == tmp_path / "run" / "glasshand" / "STOP"
    services.thumbnail("m1")
    assert captured == ["m1"]
    shots = services.screenshots
    assert shots._windows(LAYOUT) == (allowed, other)  # type: ignore[attr-defined]
    assert shots._focused(LAYOUT) == other  # type: ignore[attr-defined]
    assert shots._allow(allowed) is True  # type: ignore[attr-defined]
    assert shots._allow(other) is False  # type: ignore[attr-defined]


# --------------------------------------------------------------------------------------------
# run_worker and its helpers
# --------------------------------------------------------------------------------------------


class Exited(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


def fake_exit(code: int) -> NoReturn:
    raise Exited(code)


def test_raise_exit_turns_signals_into_system_exit() -> None:
    with pytest.raises(SystemExit) as exc:
        worker_mod._raise_exit(signal.SIGTERM, None)
    assert exc.value.code == 128 + signal.SIGTERM


def test_release_on_guardian_loss_uses_a_fresh_connection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    opened: list[str] = []
    released: list[tuple[object, Path]] = []

    class Conn:
        def __enter__(self) -> "Conn":
            return self

        def __exit__(self, *_: object) -> None:
            opened.append("closed")

    def fake_open(display: str) -> Conn:
        opened.append(display)
        return Conn()

    monkeypatch.setattr(XConnection, "open", fake_open)
    monkeypatch.setattr(worker_mod, "release_everything", lambda c, m: released.append((c, m)))
    worker_mod._release_on_guardian_loss(":9")()
    assert opened == [":9", "closed"]
    assert released[0][1] == tmp_path / "glasshand" / "held-keys.json"


def test_exit_now_flushes_and_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "_exit", fake_exit)
    with pytest.raises(Exited) as exc:
        worker_mod._exit_now(3)
    assert exc.value.code == 3


class RunRig:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.events: list[Any] = []
        self.pdeath_ok = True
        self.config_error: Exception | None = None
        self.open_error: Exception | None = None
        self.build_error: Exception | None = None
        self.conn = FakeConn()
        self.serve_code = 0
        self.mine, theirs = socket.socketpair()
        self.fd = os.dup(theirs.fileno())
        theirs.close()
        monkeypatch.setattr(nonet, "install", lambda: self.events.append("nonet"))
        monkeypatch.setattr(worker_mod, "set_parent_death_signal", self.pdeath)
        monkeypatch.setattr(signal, "signal", self.signal)
        monkeypatch.setattr(worker_mod, "exit_on_guardian_eof", self.eof_watch)
        monkeypatch.setattr(worker_mod, "load_config", self.load_config)
        monkeypatch.setattr(XConnection, "open", self.open)
        monkeypatch.setattr(worker_mod, "build_app", self.build)
        monkeypatch.setattr(worker_mod, "_serve", self.serve)

    def pdeath(self, signum: int, parent: int) -> bool:
        self.events.append(("pdeath", signum, parent))
        return self.pdeath_ok

    def signal(self, signum: int, handler: Callable[..., None]) -> None:
        self.events.append(("signal", signum))

    def eof_watch(self, fd: int, release: Callable[[], None]) -> None:
        self.events.append("eof-watch")

    def load_config(self) -> Config:
        if self.config_error is not None:
            raise self.config_error
        return Config()

    def open(self, display: str, *, timeout_s: float = 1.0) -> FakeConn:
        if self.open_error is not None:
            raise self.open_error
        self.events.append(("open", display, timeout_s))
        return self.conn

    def build(
        self, config: Config, conn: object, journal: object, display: str, notices: list[str]
    ) -> str:
        self.journal = journal
        if self.build_error is not None:
            raise self.build_error
        self.events.append(("build", display, tuple(notices)))
        return "app"

    def serve(self, app: object, conn: object) -> int:
        self.events.append(("serve", app))
        return self.serve_code

    def close(self) -> None:
        journal = getattr(self, "journal", None)
        if journal is not None:
            journal._conn.close()  # the worker never closes it: os._exit ends the process
        self.mine.close()
        with_suppress_close(self.fd)


def with_suppress_close(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> Any:
    r = RunRig(monkeypatch)
    yield r
    r.close()


def test_run_worker_success_path(rig: RunRig) -> None:
    rig.serve_code = 143
    with pytest.raises(Exited) as exc:
        run_worker(rig.fd, ":5", ["warn"], exit_fn=fake_exit)
    assert exc.value.code == 143
    assert rig.events[0] == "nonet"
    assert rig.events[1] == ("pdeath", signal.SIGTERM, os.getppid())
    assert [e for e in rig.events if isinstance(e, tuple) and e[0] == "signal"] == [
        ("signal", signal.SIGTERM),
        ("signal", signal.SIGINT),
        ("signal", signal.SIGHUP),
    ]
    assert "eof-watch" in rig.events
    assert ("open", ":5", 1.0) in rig.events
    assert ("build", ":5", ("warn",)) in rig.events
    assert rig.events[-1] == ("serve", "app")


@pytest.mark.parametrize("display", ["", "host:0", ":x", "0"])
def test_run_worker_refuses_bad_display(
    rig: RunRig, display: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_worker(rig.fd, display, exit_fn=fake_exit) == worker_mod.EXIT_SETUP_FAILED
    assert "local display" in capsys.readouterr().err


def test_run_worker_refuses_bad_fd(rig: RunRig, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_worker(1, ":5", exit_fn=fake_exit) == worker_mod.EXIT_SETUP_FAILED
    assert "refusing to run" in capsys.readouterr().err


def test_run_worker_exits_when_the_guardian_is_already_gone(rig: RunRig) -> None:
    rig.pdeath_ok = False
    assert run_worker(rig.fd, ":5", exit_fn=fake_exit) == worker_mod.EXIT_GUARDIAN_GONE


@pytest.mark.parametrize(
    ("attr", "error"),
    [
        ("config_error", ConfigError("bad config")),
        ("open_error", XConnectionError("no display")),
    ],
)
def test_run_worker_setup_failures(rig: RunRig, attr: str, error: Exception) -> None:
    setattr(rig, attr, error)
    assert run_worker(rig.fd, ":5", exit_fn=fake_exit) == worker_mod.EXIT_SETUP_FAILED


def test_run_worker_build_failure_closes_the_connection(rig: RunRig) -> None:
    rig.build_error = GlasshandError(ErrorCode.TIMEOUT, "X request timed out")
    assert run_worker(rig.fd, ":5", exit_fn=fake_exit) == worker_mod.EXIT_SETUP_FAILED
    assert rig.conn.closed


# --------------------------------------------------------------------------------------------
# _serve
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raised", "code"),
    [(None, 0), (SystemExit(143), 143), (SystemExit("text"), 1), (RuntimeError("bug"), 1)],
)
def test_serve_exit_codes(
    monkeypatch: pytest.MonkeyPatch, raised: BaseException | None, code: int
) -> None:
    async def fake_serve(app: object) -> None:
        if raised is not None:
            raise raised

    monkeypatch.setattr(worker_mod, "serve_stdio", fake_serve)
    conn = FakeConn()
    assert worker_mod._serve(object(), conn) == code  # type: ignore[arg-type]
    assert conn.closed
