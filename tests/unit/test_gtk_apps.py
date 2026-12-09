"""Unit tests for the GTK test-app helpers (no GTK, no X, no D-Bus: only plain processes)."""

import ast
import subprocess
import sys
from pathlib import Path

import pytest
from tests.integration import gtk_apps
from tests.integration.gtk_apps import (
    APPS_DIR,
    AppStartError,
    app_argv,
    app_env,
    read_events,
    stop_pid,
    wait_ready,
)

SCRIPTS = ("keylog_gtk3.py", "keylog_gtk4.py", "slow_app.py", "fake_prompt.py")


def _sleeper() -> "subprocess.Popen[bytes]":
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_env_enables_atspi_per_app_only() -> None:
    base = {"PATH": "/bin", "DISPLAY": ":0", "NO_AT_BRIDGE": "1", "SECRET_TOKEN": "x", "HOME": "/h"}
    env = app_env(base, ":99")
    assert env["DISPLAY"] == ":99"
    assert env["GNOME_ACCESSIBILITY"] == "1"
    assert "NO_AT_BRIDGE" not in env
    assert "SECRET_TOKEN" not in env
    assert env["PATH"] == "/bin"
    assert env["HOME"] == "/h"


def test_env_skips_missing_variables() -> None:
    assert set(app_env({}, ":99")) == {"DISPLAY", "GNOME_ACCESSIBILITY"}


def test_argv_uses_the_system_python_isolated() -> None:
    argv = app_argv("slow_app.py", ":99", Path("/o.jsonl"), ("--block-ms", "5"))
    assert argv[:2] == ["/usr/bin/python3", "-I"]
    assert argv[2] == str(APPS_DIR / "slow_app.py")
    assert argv[3:] == ["--display", ":99", "--out", "/o.jsonl", "--block-ms", "5"]


def test_argv_without_extra() -> None:
    assert app_argv("fake_prompt.py", ":99", Path("/o"))[-2:] == ["--out", "/o"]


def test_read_events(tmp_path: Path) -> None:
    out = tmp_path / "e.jsonl"
    assert read_events(out) == []
    out.write_text('{"event": "ready"}\n{"event": "pre', encoding="utf-8")
    assert read_events(out) == [{"event": "ready"}]


def test_wait_ready_returns_the_ready_event(tmp_path: Path) -> None:
    out = tmp_path / "e.jsonl"
    out.write_text('{"event": "x"}\n{"event": "ready", "window": 5, "pid": 7}\n', encoding="utf-8")
    process = _sleeper()
    try:
        assert wait_ready(process, out, 5) == {"event": "ready", "window": 5, "pid": 7}
    finally:
        stop_pid(process.pid)
        process.wait()


def test_wait_ready_fails_when_the_app_exits(tmp_path: Path) -> None:
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    with pytest.raises(AppStartError, match="exited"):
        wait_ready(process, tmp_path / "e.jsonl", 5)


def test_wait_ready_times_out(tmp_path: Path) -> None:
    process = _sleeper()
    try:
        with pytest.raises(AppStartError, match="did not report ready"):
            wait_ready(process, tmp_path / "e.jsonl", 0.2)
    finally:
        stop_pid(process.pid)
        process.wait()


def test_stop_pid_terminates_and_tolerates_a_missing_process() -> None:
    process = _sleeper()
    stop_pid(process.pid)
    process.wait(timeout=5)
    stop_pid(process.pid)  # already gone: no error


def test_stop_pid_escalates_to_sigkill() -> None:
    code = (
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print(1, flush=True)\n"
        "time.sleep(60)\n"
    )
    process = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)  # noqa: S603
    assert process.stdout is not None
    process.stdout.readline()  # the handler is installed
    stop_pid(process.pid, timeout_s=0.3)
    assert process.wait(timeout=5) < 0
    process.stdout.close()


def test_alive_treats_a_zombie_as_gone() -> None:
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    while (
        Path(f"/proc/{process.pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
        != "Z"
    ):
        pass
    assert not gtk_apps._alive(process.pid)
    process.wait()
    assert not gtk_apps._alive(process.pid)


@pytest.mark.parametrize("script", SCRIPTS)
def test_apps_are_valid_python_and_never_set_a11y_state(script: str) -> None:
    source = (APPS_DIR / script).read_text(encoding="utf-8")
    ast.parse(source)
    for forbidden in ("gsettings", "dconf", "ScreenReaderEnabled", "IsEnabled"):
        assert forbidden not in source
