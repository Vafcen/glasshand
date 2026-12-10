"""The bridge on a real gnome-shell (X11), with real GNOME apps, in an isolated session.

Runs only through ``scripts/ci-integration.sh start --gnome`` (the manual "GNOME" workflow):
Xvfb, a private session bus, gnome-shell as the window manager, GNOME Text Editor and
Calculator. It covers what an imitation cannot: which window has the focus and who holds the
input while the shell itself is modal, and that everyday use is not refused under mutter.

The test's own keys and clicks come from its own X connection. XTest events do not count as
user activity, so they do not pause the bridge.
"""

import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from tests.e2e import bridge_env, glasshand_stop
from tests.integration.gtk_apps import SYSTEM_PYTHON, app_argv, read_events, stop_pid
from tests.integration.test_launch_a11y_session import ready_pid
from tests.mcp_stdio import McpProcess
from Xlib import XK, X
from Xlib import display as xdisplay
from Xlib.ext import xtest

from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowTracker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not os.environ.get("GLASSHAND_GNOME"), reason="needs a real gnome-shell"),
]

ROOT = Path(__file__).resolve().parent.parent.parent
WAIT_S = 20.0
PERSON = ("Escape", "Alt_L", "Super_L")
"""Keys that only the test's own hands press; some reach the application."""


class Harness:
    """The person at the desk: opens and closes the shell's own interface."""

    def __init__(self, display: str) -> None:
        self._display = xdisplay.Display(f"unix{display}")
        self.conn = XConnection.open(display)

    def close(self) -> None:
        self.conn.close()
        self._display.close()

    def keys(self, *names: str) -> None:
        codes = [self._display.keysym_to_keycode(XK.string_to_keysym(n)) for n in names]
        for code in codes:
            xtest.fake_input(self._display, X.KeyPress, code)
        for code in reversed(codes):
            xtest.fake_input(self._display, X.KeyRelease, code)
        self._display.sync()
        time.sleep(1.5)

    def click(self, x: int, y: int) -> None:
        xtest.fake_input(self._display, X.MotionNotify, x=x, y=y)
        self._display.sync()
        time.sleep(0.3)
        xtest.fake_input(self._display, X.ButtonPress, 1)
        xtest.fake_input(self._display, X.ButtonRelease, 1)
        self._display.sync()
        time.sleep(1.5)

    @staticmethod
    def overview(show: bool) -> None:
        subprocess.run(  # noqa: S603 - fixed argv, the isolated session bus of the CI script
            [  # noqa: S607
                "gdbus", "call", "--session", "--dest", "org.gnome.Shell",
                "--object-path", "/org/gnome/Shell",
                "--method", "org.freedesktop.DBus.Properties.Set",
                "org.gnome.Shell", "OverviewActive", "<true>" if show else "<false>",
            ],
            check=True, timeout=30, stdout=subprocess.DEVNULL,
        )  # fmt: skip
        time.sleep(2.0)

    def settle(self) -> None:
        """Close whatever the shell has open."""
        self.keys("Escape")
        self.keys("Escape")
        self.overview(False)
        deadline = time.monotonic() + WAIT_S
        while self.conn.input_grabbed():
            assert time.monotonic() < deadline, "gnome-shell never let go of the input"
            time.sleep(0.2)

    def pid_of(self, wm_class: str) -> int:
        for window in WindowTracker(self.conn).list_windows(MonitorLayout.read(self.conn)):
            if window.info.wm_class.lower() == wm_class.lower() and window.info.xres_pid:
                return window.info.xres_pid
        raise AssertionError(f"no window of {wm_class}")


@dataclass
class Desk:
    """A bridge on the GNOME session."""

    server: McpProcess
    harness: Harness
    env: dict[str, str]
    log: Path
    pids: list[int] = field(default_factory=list)

    def call(self, tool: str, args: Mapping[str, Any] | None = None) -> str:
        time.sleep(0.3)
        result = self.server.call_tool(tool, args or {}, timeout_s=40)
        return "\n".join(str(b["text"]) for b in result["content"] if b["type"] == "text")

    def act(self, *steps: Mapping[str, Any], returns: str = "none") -> str:
        return self.call("act", {"steps": list(steps), "return": returns})

    def launch(self, app: str, wm_class: str) -> str:
        line = self.call("launch", {"app": app})
        assert re.match(r"w[0-9]+", line), line
        self.pids.append(self.harness.pid_of(wm_class))
        return line.split()[0].rstrip("*")

    def view_until(self, window: str, wanted: str) -> str:
        deadline = time.monotonic() + WAIT_S
        while wanted not in (view := self.call("view", {"window": window, "max_nodes": 300})):
            assert time.monotonic() < deadline, f"no {wanted!r} in:\n{view}"
            time.sleep(0.5)
        return view

    def presses(self) -> list[str]:
        time.sleep(0.5)  # the app logs asynchronously
        pressed = [e["name"] for e in read_events(self.log) if e["event"] == "press"]
        return [name for name in pressed if name not in PERSON]

    def clicks(self) -> list[int]:
        return [e["button"] for e in read_events(self.log) if e["event"] == "button_press"]


@pytest.fixture
def desk(x_display: str, tmp_path: Path) -> Iterator[Desk]:
    log = tmp_path / "form.jsonl"
    env = bridge_env(tmp_path, x_display)
    folder = Path(env["XDG_CONFIG_HOME"]) / "glasshand"
    folder.mkdir(mode=0o700, parents=True)
    config = ""
    for name, wm_class, exe, launch in (
        ("editor", "gnome-text-editor", "/usr/bin/gnome-text-editor",
         ["/usr/bin/gnome-text-editor", "--new-window"]),
        ("calculator", "gnome-calculator", "/usr/bin/gnome-calculator",
         ["/usr/bin/gnome-calculator"]),
        ("form", "glasshand-keylog-gtk3", str(Path(SYSTEM_PYTHON).resolve()),
         app_argv("keylog_gtk3.py", x_display, log)),
    ):  # fmt: skip
        config += f"[apps.{name}]\nwm_class = {json.dumps(wm_class)}\n"
        config += f"exe = {json.dumps(exe)}\nlaunch = {json.dumps(launch)}\n"
    path = folder / "config.toml"
    path.write_text(config, encoding="utf-8")
    path.chmod(0o600)
    harness = Harness(x_display)
    stderr = tmp_path / "bridge.stderr"
    argv = [sys.executable, "-P", "-m", "glasshand", "serve"]
    desk = Desk(McpProcess(argv, env, stderr, cwd=ROOT), harness, env, log)
    try:
        harness.settle()
        desk.server.initialize(timeout_s=30)
        yield desk
    finally:
        desk.server.kill()
        for pid in desk.pids:
            stop_pid(pid)
        with suppress(AssertionError):
            harness.settle()
        harness.close()


def element(view: str, role: str, name: str) -> str:
    match = re.search(rf'^ *(e[0-9]+) {role}\*? "{re.escape(name)}"', view, re.MULTILINE)
    assert match, f"no {role} {name!r} in:\n{view}"
    return match[1]


def test_status_has_no_warning(desk: Desk) -> None:
    status = desk.call("status")
    assert "stopped: no" in status and "a11y: on" in status, status
    assert "m1* 2560x1440" in status and "m2 1920x1080" in status, status
    assert "warning" not in status, status  # both stop hotkeys could be grabbed


def test_the_text_editor(desk: Desk) -> None:
    window = desk.launch("editor", "gnome-text-editor")
    time.sleep(3.0)
    typed = desk.act({"type": "hello from glasshand"}, returns="view")
    assert "hello from glasshand" in typed, typed
    replaced = desk.act({"key": "ctrl+a"}, {"type": "second text"}, returns="view")
    assert "second text" in replaced and "hello from" not in replaced, replaced
    shot = desk.call("screenshot", {"window": window})
    size = re.match(r"s[0-9]+ \S+ ([0-9]+)x([0-9]+) ", shot)
    assert size, shot
    centre = [int(size[1]) // 2, int(size[2]) // 2]
    for step in (
        {"click": centre},
        {"scroll": "down", "at": centre},
        {"click": centre, "count": 2},
    ):
        assert desk.act(step).startswith("ok 1/1"), step


def test_the_calculator(desk: Desk) -> None:
    window = desk.launch("calculator", "gnome-calculator")
    time.sleep(3.0)
    view = desk.call("view", {"window": window, "max_nodes": 300})
    assert desk.act({"type": "6*7"}, {"key": "Return"}).startswith("ok 2/2")
    desk.view_until(window, "42")
    five = element(view, "btn", "5")
    assert desk.act({"click": five}, {"click": five}).startswith("ok 2/2")


def test_a_context_menu_can_be_used(desk: Desk) -> None:
    window = desk.launch("form", "glasshand-keylog-gtk3")
    ready_pid(desk.log)
    name = element(desk.view_until(window, '"Name"'), "txt", "Name")
    clicks = desk.clicks()
    assert desk.act({"click": name, "button": "right"}).startswith("ok 1/1")
    time.sleep(1.0)
    assert desk.clicks() == [*clicks, 3], "the right click should land on the form"
    assert desk.harness.conn.input_grabbed(), "the context menu should hold the input"
    answer = desk.act({"key": "Down"})
    assert "would not get" not in answer, answer
    assert desk.act({"key": "Escape"}).startswith("ok 1/1")


def overview(harness: Harness) -> None:
    harness.overview(True)


def run_dialog(harness: Harness) -> None:
    harness.keys("Alt_L", "F2")


def calendar_by_key(harness: Harness) -> None:
    harness.keys("Super_L", "v")


def calendar_by_click(harness: Harness) -> None:
    harness.click(1280, 10)


def window_menu(harness: Harness) -> None:
    harness.keys("Alt_L", "space")


@pytest.mark.parametrize(
    "shell_opens", [overview, run_dialog, calendar_by_key, calendar_by_click, window_menu]
)
def test_nothing_is_sent_while_the_shell_is_modal(
    desk: Desk, shell_opens: Callable[[Harness], None]
) -> None:
    window = desk.launch("form", "glasshand-keylog-gtk3")
    ready_pid(desk.log)
    desk.view_until(window, '"Name"')
    assert desk.act({"type": "a"}).startswith("ok 1/1")
    assert desk.presses() == ["a"]
    shot = desk.call("screenshot", {"window": window})
    size = re.match(r"s[0-9]+ \S+ ([0-9]+)x([0-9]+) ", shot)
    assert size, shot
    point = [int(size[1]) // 2, int(size[2]) // 2]

    shell_opens(desk.harness)
    assert desk.harness.conn.input_grabbed(), "gnome-shell should be modal now"
    refused: Sequence[Mapping[str, Any]] = (
        {"type": "b"},
        {"key": "Return"},
        {"key": "ctrl+s"},
        {"click": point},
        {"scroll": "down", "at": point},
    )
    for step in refused:
        answer = desk.act(step)
        assert answer.startswith("error STEP 1/1 APP_NOT_ALLOWED"), (step, answer)

    desk.harness.settle()
    assert desk.presses() == ["a"]
    assert desk.act({"focus": window}, {"type": "c"}).startswith("ok 2/2")
    assert desk.presses() == ["a", "c"]


def test_the_stop_hotkey_works_under_gnome(desk: Desk) -> None:
    desk.harness.keys("Control_L", "Alt_L", "Shift_L", "Pause")
    assert "stopped: yes" in desk.call("status")
    assert "STOPPED" in desk.act({"wait": 1})


def test_the_stop_command_works(desk: Desk) -> None:
    glasshand_stop(desk.env)
    time.sleep(0.5)
    assert "stopped: yes" in desk.call("status")
