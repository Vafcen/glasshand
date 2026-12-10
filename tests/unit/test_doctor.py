"""``glasshand doctor`` over fakes: no X, no D-Bus, no real config file."""

from types import SimpleNamespace

import pytest

from glasshand import __main__ as cli
from glasshand import doctor as mod
from glasshand.config import AppConfig, Config, ConfigError
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security import nonet
from glasshand.security.policy import WindowInfo
from glasshand.x11.connection import Geometry, MonitorInfo, XConnection, XConnectionError

ENV = {
    "DISPLAY": ":7",
    "XDG_RUNTIME_DIR": "/run/user/1000",
    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
    "XDG_SESSION_TYPE": "x11",
}
APP = AppConfig("editor", "org.gnome.TextEditor", "/usr/bin/gnome-text-editor", ("/usr/bin/x",))
WINDOWS = [
    WindowInfo("org.gnome.TextEditor", "org.gnome.TextEditor", APP.exe, 10, 10),
    WindowInfo("evil\u202e\n", "Evil\u202e\nok   config", "/usr/bin/other", 11, 11),
    WindowInfo("tg", "TelegramDesktop", None, 12, 12),
]


class FakeConn:
    def __init__(self) -> None:
        self.closed = False
        self.error: Exception | None = None

    def monitors(self) -> tuple[MonitorInfo, ...]:
        if self.error is not None:
            raise self.error
        return (MonitorInfo("HDMI-1", True, 0, 0, 1920, 1080),)

    def root_geometry(self) -> Geometry:
        return Geometry(0, 0, 1920, 1080)

    def close(self) -> None:
        self.closed = True


class FakeTracker:
    def __init__(self, conn: object) -> None:
        pass

    def list_windows(self, layout: object) -> list[SimpleNamespace]:
        return [SimpleNamespace(info=info) for info in WINDOWS]


@pytest.fixture
def conn(monkeypatch: pytest.MonkeyPatch) -> FakeConn:
    fake = FakeConn()
    monkeypatch.setattr(nonet, "install", lambda: None)
    monkeypatch.setattr(mod, "load_config", lambda: Config(apps=(APP,)))
    monkeypatch.setattr(XConnection, "open", lambda display: fake)
    monkeypatch.setattr(mod, "WindowTracker", FakeTracker)
    return fake


def test_a_good_setup(conn: FakeConn, capsys: pytest.CaptureFixture[str]) -> None:
    assert mod.doctor(ENV) == 0
    out = capsys.readouterr().out
    assert "FAIL" not in out
    assert "ok   config: allowed apps: editor\n" in out
    assert "ok   display :7: m1 1920x1080+0+0\n" in out
    line = '     wm_class = "org.gnome.TextEditor"  exe = "/usr/bin/gnome-text-editor"  allowed\n'
    assert line in out
    assert "exe = unknown  not allowed (class_not_allowed)\n" in out
    assert conn.closed


def test_a_hostile_window_class_cannot_forge_a_line(
    conn: FakeConn, capsys: pytest.CaptureFixture[str]
) -> None:
    mod.doctor(ENV)
    out = capsys.readouterr().out
    assert "\u202e" not in out
    assert sum(line.startswith("ok   config") for line in out.splitlines()) == 1


@pytest.mark.parametrize(
    ("name", "value", "expected"),
    [
        ("XDG_RUNTIME_DIR", "", "FAIL XDG_RUNTIME_DIR is not set"),
        ("DBUS_SESSION_BUS_ADDRESS", "", "FAIL DBUS_SESSION_BUS_ADDRESS is not set"),
        ("XDG_SESSION_TYPE", "wayland", "FAIL session: this is Wayland"),
        ("DISPLAY", "", "FAIL DISPLAY must name a local X display"),
        ("DISPLAY", "host:0", "FAIL DISPLAY must name a local X display"),
    ],
)
def test_a_bad_environment(
    conn: FakeConn, capsys: pytest.CaptureFixture[str], name: str, value: str, expected: str
) -> None:
    assert mod.doctor({**ENV, name: value}) == 1
    assert expected in capsys.readouterr().out


def test_a_bad_config_still_lists_the_windows(
    conn: FakeConn, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse() -> Config:
        raise ConfigError("config file not found: create it")

    monkeypatch.setattr(mod, "load_config", refuse)
    assert mod.doctor(ENV) == 1
    out = capsys.readouterr().out
    assert "FAIL config: config file not found" in out
    assert "gnome-text-editor" in out


def test_no_x_server(
    conn: FakeConn, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(display: str) -> FakeConn:
        raise XConnectionError("cannot connect")

    monkeypatch.setattr(XConnection, "open", refuse)
    assert mod.doctor(ENV) == 1
    assert "FAIL display: cannot connect" in capsys.readouterr().out


def test_an_x_error_closes_the_connection(
    conn: FakeConn, capsys: pytest.CaptureFixture[str]
) -> None:
    conn.error = GlasshandError(ErrorCode.TIMEOUT, "X is slow")
    assert mod.doctor(ENV) == 1
    assert "X is slow" in capsys.readouterr().out
    assert conn.closed


def test_the_command_line_runs_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "doctor", lambda environ: 1 if "PATH" in environ else 0)
    monkeypatch.setenv("PATH", "/usr/bin")
    assert cli.main(["doctor"]) == 1
