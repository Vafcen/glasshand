"""Helpers for the end-to-end tests that run ``python -m glasshand serve`` on the test display.

The bridge gets the isolated test display from the ``x_display`` fixture (never the real one),
temporary XDG directories, and a 0600 config that allowlists only the python-xlib key logger
(``tests/apps/keylog_xlib.py``) by its WM_CLASS plus the resolved test interpreter, launched
through the bridge's own ``launch`` tool.
"""

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tests.mcp_stdio import McpProcess

ROOT = Path(__file__).resolve().parent.parent
KEYLOG = ROOT / "tests" / "apps" / "keylog_xlib.py"
APP_NAME = "keylog"
WM_CLASS = "glasshand-keylog"
EVENT_TIMEOUT_S = 15.0
SETTLE_S = 0.3
KEYSYM_CONTROL_L = 0xFFE3


@dataclass(frozen=True)
class Bridge:
    """A running bridge and where its files are."""

    server: McpProcess
    env: dict[str, str]
    keylog_out: Path
    stderr: Path

    def log(self) -> str:
        """The bridge's stderr, for assertion messages."""
        return self.stderr.read_text(errors="replace") if self.stderr.exists() else ""


def write_config(config_home: Path, display: str, keylog_out: Path) -> None:
    """Write ``config.toml`` (mode 0600) allowlisting only the key logger."""
    directory = config_home / "glasshand"
    directory.mkdir(mode=0o700, parents=True)
    argv = [sys.executable, "-I", str(KEYLOG), "--display", display, "--out", str(keylog_out)]
    # JSON strings and arrays of strings are valid TOML.
    text = (
        f"[apps.{APP_NAME}]\n"
        f"wm_class = {json.dumps(WM_CLASS)}\n"
        f"exe = {json.dumps(str(Path(sys.executable).resolve()))}\n"
        f"launch = {json.dumps(argv)}\n"
        "type_without_a11y = true\n"
    )
    fd = os.open(directory / "config.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def bridge_env(
    tmp_path: Path, display: str, overrides: Mapping[str, str] | None = None
) -> dict[str, str]:
    """A minimal environment: the test display, temp XDG dirs and the isolated session bus."""
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", str(tmp_path)),
        "LANG": "C.UTF-8",
        "DISPLAY": display,  # the isolated test display from the x_display fixture
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }
    # The integration job runs under dbus-run-session: a private bus, never the user's.
    bus = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if bus:
        env["DBUS_SESSION_BUS_ADDRESS"] = bus
    env.update(overrides or {})
    return env


@contextmanager
def running_bridge(
    tmp_path: Path, display: str, env_overrides: Mapping[str, str] | None = None
) -> Iterator[Bridge]:
    """Start the bridge, initialise MCP; always kill it and the key logger afterwards.

    ``env_overrides`` replaces entries of the bridge's environment (O6 points the session bus
    at a dead address).
    """
    keylog_out = tmp_path / "keylog.jsonl"
    env = bridge_env(tmp_path, display, env_overrides)
    write_config(Path(env["XDG_CONFIG_HOME"]), display, keylog_out)
    stderr = tmp_path / "bridge.stderr"
    server = McpProcess([sys.executable, "-m", "glasshand", "serve"], env, stderr, cwd=ROOT)
    bridge = Bridge(server, env, keylog_out, stderr)
    try:
        server.initialize(timeout_s=30)
        yield bridge
    finally:
        server.kill()
        stop_keylog(keylog_out)


def stop_keylog(keylog_out: Path) -> None:
    """Terminate the key logger by the PID it reported (never by name)."""
    ready = next((e for e in read_events(keylog_out) if e["event"] == "ready"), None)
    if ready is not None:
        with suppress(ProcessLookupError):
            os.kill(int(ready["pid"]), 15)


def launch_keylog(bridge: Bridge) -> str:
    """Launch the key logger through the ``launch`` tool; return its window id."""
    result = bridge.server.call_tool("launch", {"app": APP_NAME}, timeout_s=30)
    text = McpProcess.text(result)
    assert not result.get("isError"), f"{text}\n{bridge.log()}"
    wait_for_event(bridge.keylog_out, "ready")
    window_id = text.split()[0].rstrip("*")  # "*" marks the focused window
    assert window_id.startswith("w"), text
    return window_id


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.endswith("}"):  # ignore a half-written last line
            events.append(json.loads(line))
    return events


def wait_for_event(path: Path, name: str) -> dict[str, Any]:
    deadline = time.monotonic() + EVENT_TIMEOUT_S
    while time.monotonic() < deadline:
        for event in read_events(path):
            if event["event"] == name:
                return event
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {name!r} in {path.name}")


def settled_keys(path: Path) -> list[dict[str, Any]]:
    """Key events once none has arrived for ``SETTLE_S`` (the logger runs asynchronously)."""
    last = -1
    stable_since = time.monotonic()
    deadline = time.monotonic() + EVENT_TIMEOUT_S
    while time.monotonic() < deadline:
        count = len(read_events(path))
        if count != last:
            last = count
            stable_since = time.monotonic()
        elif time.monotonic() - stable_since >= SETTLE_S:
            break
        time.sleep(0.05)
    return [e for e in read_events(path) if e["event"] in ("press", "release")]


def presses(path: Path) -> list[dict[str, Any]]:
    return [e for e in read_events(path) if e["event"] == "press"]


def worker_pid(guardian_pid: int) -> int:
    """The guardian's only child, checked to be the worker by its command line."""
    deadline = time.monotonic() + EVENT_TIMEOUT_S
    children = Path(f"/proc/{guardian_pid}/task/{guardian_pid}/children")
    while time.monotonic() < deadline:
        pids = [int(p) for p in children.read_text().split()]
        if pids:
            (pid,) = pids
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            assert b"worker" in cmdline, cmdline
            return pid
        time.sleep(0.02)
    raise AssertionError("the guardian has no worker child")


def process_gone(pid: int) -> bool:
    """True once ``pid`` has exited (it may linger as a zombie until its parent reaps it)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] in ("Z", "X")


def glasshand_stop(env: dict[str, str]) -> None:
    """``glasshand stop``: it only creates the stop file under the test XDG_RUNTIME_DIR."""
    subprocess.run(
        [sys.executable, "-m", "glasshand", "stop"],
        env=env,
        check=True,
        timeout=30,
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
    )
