"""Start and stop the GTK test apps (``tests/apps``) for the integration tests.

The apps need PyGObject, which only the distribution's Python has (``python3-gi`` from apt), so
they run as ``/usr/bin/python3 -I`` outside the project venv. Each gets its own minimal
environment: only the isolated session's variables, the test display, and the per-app
accessibility switches of DESIGN.md section 7, strategy 2 (``GNOME_ACCESSIBILITY=1``,
``NO_AT_BRIDGE`` unset). That registers a GTK3 app on the AT-SPI bus without writing any setting
or any ``org.a11y.Status`` property.
"""

import json
import os
import signal
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SYSTEM_PYTHON = "/usr/bin/python3"
APPS_DIR = Path(__file__).resolve().parent.parent / "apps"
READY_TIMEOUT_S = 20.0
STOP_TIMEOUT_S = 5.0
POLL_S = 0.05

# Variables copied from the (isolated) session environment into an app's own environment.
INHERITED_VARS = (
    "PATH",
    "HOME",
    "LANG",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
)


class AppStartError(RuntimeError):
    """A test app exited or never reported ``ready``."""


@dataclass(frozen=True)
class GtkApp:
    """A running test app, as reported by its ``ready`` event."""

    process: "subprocess.Popen[bytes]"
    pid: int
    window: int
    out: Path


def app_env(base: Mapping[str, str], display: str) -> dict[str, str]:
    """The environment of a test app: the session's variables plus the AT-SPI switches."""
    env = {name: base[name] for name in INHERITED_VARS if name in base}
    env["DISPLAY"] = display
    env["GNOME_ACCESSIBILITY"] = "1"
    # NO_AT_BRIDGE is deliberately absent: it would stop GTK3 from loading its AT-SPI bridge.
    return env


def app_argv(script: str, display: str, out: Path, extra: tuple[str, ...] = ()) -> list[str]:
    """The command line that starts ``tests/apps/<script>`` with the system Python."""
    return [
        SYSTEM_PYTHON,
        "-I",
        str(APPS_DIR / script),
        "--display",
        display,
        "--out",
        str(out),
        *extra,
    ]


def read_events(path: Path) -> list[dict[str, Any]]:
    """The complete JSONL records in ``path`` (a half-written last line is ignored)."""
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.endswith("}"):
            events.append(json.loads(line))
    return events


def wait_ready(
    process: "subprocess.Popen[bytes]", out: Path, timeout_s: float = READY_TIMEOUT_S
) -> dict[str, Any]:
    """Wait for the ``ready`` record; raise ``AppStartError`` if the app exits or times out."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for event in read_events(out):
            if event.get("event") == "ready":
                return event
        if process.poll() is not None:
            msg = f"test app exited with status {process.returncode} before reporting ready"
            raise AppStartError(msg)
        time.sleep(POLL_S)
    msg = f"test app did not report ready within {timeout_s} s"
    raise AppStartError(msg)


def stop_pid(pid: int, timeout_s: float = STOP_TIMEOUT_S) -> None:
    """Terminate one process by PID: SIGTERM, then SIGKILL if it is still there."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if not _alive(pid):
                return
            time.sleep(POLL_S)


def _alive(pid: int) -> bool:
    """Whether ``pid`` is running; a zombie counts as gone."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return False
    return state != "Z"


def start_app(
    script: str,
    display: str,
    out: Path,
    base_env: Mapping[str, str],
    extra: tuple[str, ...] = (),
) -> GtkApp:
    """Start a test app and return it once it reported ``ready``; stop it on failure."""
    process = subprocess.Popen(  # noqa: S603 - fixed argv: system python and a repo script
        app_argv(script, display, out, extra),
        env=app_env(base_env, display),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = wait_ready(process, out)
    except AppStartError:
        stop_pid(process.pid)
        process.wait()
        raise
    return GtkApp(process=process, pid=int(ready["pid"]), window=int(ready["window"]), out=out)


def stop_app(app: GtkApp) -> None:
    """Stop an app by PID and reap it."""
    stop_pid(app.pid)
    app.process.wait(timeout=STOP_TIMEOUT_S)
