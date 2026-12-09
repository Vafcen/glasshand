"""Unit tests for guardian/serve.py: the guardian's watchers, emergency stop and startup."""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from glasshand.config import Config, ConfigError, Hotkeys, Limits
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.guardian import serve as serve_mod
from glasshand.guardian.hotkey import HotkeyError
from glasshand.guardian.journal import GuardianState, Item, write_mirror
from glasshand.guardian.serve import Guardian, release_items, serve
from glasshand.guardian.supervisor import worker_argv
from glasshand.security import nonet
from glasshand.security.audit import AuditLog
from glasshand.x11.connection import (
    InputDevice,
    InputEvent,
    KeyboardMapping,
    XConnection,
    XConnectionError,
)

SHIFT_L, CONTROL_L = 0xFFE1, 0xFFE3
MAPPING = KeyboardMapping(8, 10, ((SHIFT_L,), (CONTROL_L,), (0x61,)))


@dataclass
class FakeX:
    keys: list[tuple[int, bool]] = field(default_factory=list)
    buttons: list[tuple[int, bool]] = field(default_factory=list)
    fail_codes: set[int] = field(default_factory=set)
    mapping_error: Exception | None = None
    closed: bool = False
    selected: bool = False
    select_error: Exception | None = None

    def keyboard_mapping(self) -> KeyboardMapping:
        if self.mapping_error is not None:
            raise self.mapping_error
        return MAPPING

    def fake_key(self, keycode: int, press: bool) -> None:
        if keycode in self.fail_codes:
            raise XConnectionError("gone")
        self.keys.append((keycode, press))

    def fake_button(self, button: int, press: bool) -> None:
        if button in self.fail_codes:
            raise XConnectionError("gone")
        self.buttons.append((button, press))

    def select_input_events(self) -> None:
        if self.select_error is not None:
            raise self.select_error
        self.selected = True

    def input_devices(self) -> tuple[InputDevice, ...]:
        return ()

    def drain_input_events(self) -> tuple[InputEvent, ...]:
        return ()

    def input_fd(self) -> int:
        return -1

    def close(self) -> None:
        self.closed = True


@dataclass
class Poll:
    fired: list[bool] = field(default_factory=list)
    error: Exception | None = None
    calls: int = 0

    def poll(self) -> bool:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.fired.pop(0) if self.fired else False


@dataclass
class FakeActivity:
    active: bool = False
    error: Exception | None = None
    polls: int = 0

    def poll(self) -> None:
        self.polls += 1
        if self.error is not None:
            raise self.error

    def user_active(self, now: float | None = None) -> bool:
        return self.active


@dataclass
class FakeHolder:
    ok: bool = True
    calls: int = 0

    def release_held(self) -> bool:
        self.calls += 1
        return self.ok


class Rig:
    def __init__(self, tmp_path: Path) -> None:
        self.conn = FakeX()
        self.mirror = tmp_path / "run" / "held-keys.json"
        self.hotkeys = Poll()
        self.stop_file = Poll()
        self.activity = FakeActivity()
        self.audit_path = tmp_path / "audit.jsonl"
        self.logs: list[str] = []
        self.holder = FakeHolder()
        self.guardian = Guardian(
            self.conn,
            self.mirror,
            hotkeys=self.hotkeys,
            stop_file=self.stop_file,
            activity=self.activity,
            audit=AuditLog(self.audit_path),
            log=self.logs.append,
        )
        self.guardian.attach(self.holder)

    def audit(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


# --------------------------------------------------------------------------------------------
# release_items
# --------------------------------------------------------------------------------------------


def test_release_items_releases_keys_and_buttons() -> None:
    conn = FakeX()
    release_items(conn, frozenset({Item("key", 50), Item("button", 1), Item("key", 37)}))
    assert conn.keys == [(37, False), (50, False)]
    assert conn.buttons == [(1, False)]


def test_release_items_tries_everything_then_raises() -> None:
    conn = FakeX(fail_codes={37, 2})
    items = frozenset({Item("key", 37), Item("key", 50), Item("button", 2), Item("button", 3)})
    with pytest.raises(RuntimeError, match="2 of 4"):
        release_items(conn, items)
    assert conn.keys == [(50, False)]
    assert conn.buttons == [(3, False)]


# --------------------------------------------------------------------------------------------
# Guardian
# --------------------------------------------------------------------------------------------


def test_idle_tick_polls_everything(rig: Rig) -> None:
    rig.guardian.tick()
    assert (rig.hotkeys.calls, rig.stop_file.calls, rig.activity.polls) == (1, 1, 1)
    assert rig.guardian.state() == GuardianState(stopped=False, user_active=False)
    rig.activity.active = True
    assert rig.guardian.state() == GuardianState(stopped=False, user_active=True)
    assert not rig.audit_path.exists()


def test_hotkey_stops_and_releases_everything(rig: Rig) -> None:
    write_mirror(rig.mirror, frozenset({Item("key", 10)}))
    rig.hotkeys.fired = [True]
    rig.guardian.tick()
    assert rig.guardian.stopped
    assert rig.guardian.state().stopped
    assert rig.holder.calls == 1
    # Mirrored key 10 plus both modifiers, then buttons 1-3.
    assert sorted(rig.conn.keys) == [(8, False), (9, False), (10, False)]
    assert rig.conn.buttons == [(1, False), (2, False), (3, False)]
    assert [(r["level"], r["event"], r["tool"]) for r in rig.audit()] == [
        ("security", "stop", "hotkey"),
        ("security", "forced_release", "hotkey"),
    ]
    assert "emergency stop (hotkey)" in rig.logs[0]


def test_stop_is_latched_and_idempotent(rig: Rig) -> None:
    rig.stop_file.fired = [True, True]
    rig.guardian.tick()
    rig.guardian.tick()
    rig.hotkeys.fired = [True]
    rig.guardian.tick()
    assert rig.holder.calls == 1
    assert len(rig.audit()) == 2
    assert rig.audit()[0]["tool"] == "stop file"
    assert rig.guardian.state().stopped


def test_emergency_stop_without_supervisor(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    fresh = Guardian(
        rig.conn,
        rig.mirror,
        hotkeys=rig.hotkeys,
        stop_file=rig.stop_file,
        activity=rig.activity,
        audit=AuditLog(rig.audit_path),
        log=rig.logs.append,
    )
    fresh.emergency_stop("test")
    assert fresh.stopped
    assert rig.conn.buttons


def test_failing_watcher_is_dropped_and_stops(rig: Rig) -> None:
    rig.hotkeys.error = XConnectionError("X connection closed")
    rig.guardian.tick()
    assert rig.guardian.stopped
    assert rig.audit()[0]["tool"] == "hotkey failure"
    rig.guardian.tick()
    assert rig.hotkeys.calls == 1, "a dead watcher is not polled again"
    assert rig.stop_file.calls == 2


def test_failing_activity_monitor_stops(rig: Rig) -> None:
    rig.activity.error = XConnectionError("X connection closed")
    rig.activity.active = True
    rig.guardian.tick()
    assert rig.guardian.stopped
    assert rig.guardian.state() == GuardianState(stopped=True, user_active=False)
    rig.guardian.tick()
    assert rig.activity.polls == 1


def test_release_problems_are_reported(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.holder.ok = False
    rig.conn.fail_codes = {1}
    rig.guardian.emergency_stop("hotkey")
    assert any("glasshand release" in line for line in rig.logs)


def test_release_everything_crash_is_survived(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(serve_mod, "release_everything", boom)
    rig.guardian.emergency_stop("hotkey")
    assert any("release after the stop failed" in line for line in rig.logs)
    assert rig.guardian.stopped


def test_audit_failure_is_logged(rig: Rig) -> None:
    rig.audit_path.mkdir()  # cannot be opened as a file
    rig.guardian.emergency_stop("stop file")
    assert any("audit log write failed" in line for line in rig.logs)


def test_release_callback_uses_the_guardian_connection(rig: Rig) -> None:
    rig.guardian.release(frozenset({Item("key", 40)}))
    assert rig.conn.keys == [(40, False)]


def test_default_log_goes_to_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    guardian = Guardian(
        FakeX(),
        tmp_path / "m.json",
        hotkeys=Poll(),
        stop_file=Poll(),
        activity=FakeActivity(),
        audit=AuditLog(tmp_path / "a.jsonl"),
    )
    guardian.emergency_stop("hotkey")
    assert "glasshand guardian: emergency stop (hotkey)" in capsys.readouterr().err


# --------------------------------------------------------------------------------------------
# serve()
# --------------------------------------------------------------------------------------------


class FakeGrabber:
    error: Exception | None = None
    warnings_: tuple[str, ...] = ()
    instances: list["FakeGrabber"] = []  # noqa: RUF012 - test registry

    def __init__(self, conn: object, chords: tuple[str, ...]) -> None:
        self.conn = conn
        self.chords = chords
        FakeGrabber.instances.append(self)

    @property
    def warnings(self) -> tuple[str, ...]:
        return self.warnings_

    def start(self) -> tuple[str, ...]:
        if self.error is not None:
            raise self.error
        return self.chords

    def poll(self) -> bool:
        return False


class FakeSupervisor:
    instances: list["FakeSupervisor"] = []  # noqa: RUF012 - test registry
    result = 0

    def __init__(self, spawn: Any, release: Any, mirror: Path, **kwargs: Any) -> None:
        self.spawn = spawn
        self.release = release
        self.mirror = mirror
        self.kwargs = kwargs
        FakeSupervisor.instances.append(self)

    def release_held(self) -> bool:
        return True

    def run(self) -> int:
        return self.result


class ServeRig:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.env = {"DISPLAY": ":42", "XDG_RUNTIME_DIR": str(tmp_path / "run")}
        self.config = Config(
            hotkeys=Hotkeys(stop=("ctrl+alt+shift+Pause", "ctrl+alt+shift+End")),
            limits=Limits(x_request_timeout_s=0.5, key_held_timeout_s=1.0),
        )
        self.config_error: Exception | None = None
        self.opened: list[tuple[str, float]] = []
        self.conns: list[FakeX] = []
        self.open_errors: list[Exception | None] = []
        self.next_select_error: Exception | None = None
        self.installed = 0
        FakeGrabber.instances = []
        FakeGrabber.error = None
        FakeGrabber.warnings_ = ()
        FakeSupervisor.instances = []
        FakeSupervisor.result = 0
        monkeypatch.setattr(nonet, "install", self.install)
        monkeypatch.setattr(serve_mod, "load_config", self.load_config)
        monkeypatch.setattr(XConnection, "open", self.open)
        monkeypatch.setattr(serve_mod, "HotkeyGrabber", FakeGrabber)
        monkeypatch.setattr(serve_mod, "Supervisor", FakeSupervisor)
        monkeypatch.setattr(serve_mod, "AuditLog", lambda: AuditLog(tmp_path / "audit.jsonl"))

    def install(self) -> None:
        self.installed += 1

    def load_config(self) -> Config:
        if self.config_error is not None:
            raise self.config_error
        return self.config

    def open(self, display: str, *, timeout_s: float = 1.0) -> FakeX:
        self.opened.append((display, timeout_s))
        error = self.open_errors.pop(0) if self.open_errors else None
        if error is not None:
            raise error
        conn = FakeX(select_error=self.next_select_error if self.conns else None)
        self.conns.append(conn)
        return conn

    def run(self) -> int:
        return serve(self.env)


@pytest.fixture
def srig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ServeRig:
    return ServeRig(tmp_path, monkeypatch)


def test_serve_wires_everything(srig: ServeRig) -> None:
    FakeGrabber.warnings_ = ("stop hotkey 'ctrl+alt+shift+End' not grabbed: BadAccess",)
    FakeSupervisor.result = 3
    assert srig.run() == 3
    assert srig.installed == 1
    assert srig.opened == [(":42", 0.5), (":42", 0.5)]
    control, activity = srig.conns
    assert control.buttons == [(1, False), (2, False), (3, False)], "startup cleanup ran"
    assert activity.selected
    assert FakeGrabber.instances[0].conn is control
    assert FakeGrabber.instances[0].chords == srig.config.hotkeys.stop
    (supervisor,) = FakeSupervisor.instances
    assert supervisor.mirror == Path(srig.env["XDG_RUNTIME_DIR"]) / "glasshand" / "held-keys.json"
    assert supervisor.kwargs["config"].max_hold_ms == 1000.0
    assert supervisor.kwargs["state"]() == GuardianState(stopped=False, user_active=False)
    supervisor.kwargs["tick"]()
    assert supervisor.spawn._argv(7) == [
        *worker_argv(7),
        "--display",
        ":42",
        "--notice",
        "stop hotkey 'ctrl+alt+shift+End' not grabbed: BadAccess",
    ]
    assert control.closed and activity.closed


@pytest.mark.parametrize("display", ["", "localhost:0", "tcp/x:1", ":abc", "unix:0"])
def test_serve_refuses_non_local_display(
    srig: ServeRig, display: str, capsys: pytest.CaptureFixture[str]
) -> None:
    srig.env["DISPLAY"] = display
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    assert "local X display" in capsys.readouterr().err
    assert srig.opened == []


def test_serve_refuses_bad_config(srig: ServeRig, capsys: pytest.CaptureFixture[str]) -> None:
    srig.config_error = ConfigError("config file must have mode 0600")
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    assert "mode 0600" in capsys.readouterr().err


def test_serve_refuses_without_runtime_dir(srig: ServeRig) -> None:
    del srig.env["XDG_RUNTIME_DIR"]
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED


def test_serve_refuses_without_x(srig: ServeRig, capsys: pytest.CaptureFixture[str]) -> None:
    srig.open_errors = [XConnectionError("cannot open X display ':42'")]
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    assert "cannot open X display" in capsys.readouterr().err


def test_serve_refuses_without_any_hotkey(
    srig: ServeRig, capsys: pytest.CaptureFixture[str]
) -> None:
    FakeGrabber.error = HotkeyError("no emergency-stop hotkey could be grabbed: BadAccess")
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    err = capsys.readouterr().err
    assert "refusing to start: no emergency-stop hotkey could be grabbed" in err
    assert srig.conns[0].closed
    assert FakeSupervisor.instances == []


@pytest.mark.parametrize(
    "error",
    [XConnectionError("no XInput 2"), GlasshandError(ErrorCode.TIMEOUT, "X request timed out")],
)
def test_serve_refuses_without_activity_detection(srig: ServeRig, error: Exception) -> None:
    srig.next_select_error = error
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    assert all(conn.closed for conn in srig.conns)


def test_serve_second_connection_failure(srig: ServeRig) -> None:
    srig.open_errors = [None, XConnectionError("too many clients")]
    assert srig.run() == serve_mod.EXIT_SETUP_FAILED
    assert srig.conns[0].closed


def test_serve_reports_cleanup_failures(
    srig: ServeRig, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    original: Callable[..., FakeX] = srig.open

    def open_failing(display: str, *, timeout_s: float = 1.0) -> FakeX:
        conn = original(display, timeout_s=timeout_s)
        conn.mapping_error = XConnectionError("mapping")
        return conn

    monkeypatch.setattr(XConnection, "open", open_failing)
    assert srig.run() == 0
    assert "startup cleanup: 1 releases failed" in capsys.readouterr().err


def test_serve_reads_os_environ_by_default(srig: ServeRig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISPLAY", "remote:0")
    assert serve() == serve_mod.EXIT_SETUP_FAILED
