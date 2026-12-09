"""``launch`` with the per-app accessibility environment (DESIGN.md section 7, strategy 2).

Runs only inside ``scripts/ci-integration.sh`` (isolated session bus, Xvfb, at-spi-bus-launcher).

``org.a11y.Status.IsEnabled`` must be false for this test, so that the app can only appear on the
AT-SPI bus because of the environment ``launch`` gives it. Nothing sets the property: the CI
session has a fresh, empty ``XDG_CONFIG_HOME`` (no dconf database), so the launcher's own default
(``toolkit-accessibility`` false) applies from the start. The test only READS the value, before
and after, and fails with an explanation if the session did not start that way. That the bridge
sent no ``Properties.Set`` is the job of the O2 session guard (``tests/conftest.py``), which
fails the whole run at teardown on any such call.
"""

import asyncio
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.e2e import bridge_env
from tests.integration.gtk_apps import (
    APPS_DIR,
    SYSTEM_PYTHON,
    app_argv,
    app_env,
    read_events,
    stop_pid,
    wait_ready,
)
from tests.mcp_stdio import McpProcess

from glasshand.a11y.bus import A11yBus

pytestmark = pytest.mark.integration

APP_NAME = "keylog3"
WM_CLASS = "glasshand-keylog-gtk3"
CALL_TIMEOUT_S = 1.5
APPEAR_TIMEOUT_S = 15.0
ABSENT_SETTLE_S = 3.0
POLL_S = 0.2
ROOT = Path(__file__).resolve().parent.parent.parent


async def read_is_enabled() -> bool | None:
    """``org.a11y.Status.IsEnabled`` of the session, read only (``None`` if unreadable)."""
    bus = A11yBus(CALL_TIMEOUT_S)
    try:
        state = await bus.connect()
        assert state.available
        return state.enabled
    finally:
        await bus.close()


async def bus_pids() -> set[int]:
    """The PIDs of the applications registered on the AT-SPI bus (read only)."""
    bus = A11yBus(CALL_TIMEOUT_S)
    try:
        await bus.connect()
        pids: set[int] = set()
        for ref in await bus.applications():
            body = await bus.call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetConnectionUnixProcessID",
                "s",
                [ref.bus_name],
            )
            if body and isinstance(body[0], int):
                pids.add(body[0])
        return pids
    finally:
        await bus.close()


def listed(pid: int) -> bool:
    return pid in asyncio.run(asyncio.wait_for(bus_pids(), 20))


def wait_listed(pid: int) -> bool:
    deadline = time.monotonic() + APPEAR_TIMEOUT_S
    while time.monotonic() < deadline:
        if listed(pid):
            return True
        time.sleep(POLL_S)
    return False


def ready_pid(out: Path) -> int:
    """The PID in the ``ready`` record of an app that the bridge started (not our child)."""
    deadline = time.monotonic() + APPEAR_TIMEOUT_S
    while time.monotonic() < deadline:
        for event in read_events(out):
            if event.get("event") == "ready":
                return int(event["pid"])
        time.sleep(POLL_S)
    msg = "the launched app did not report ready"
    raise AssertionError(msg)


def write_config(config_home: Path, display: str, out: Path) -> None:
    """A 0600 config allowlisting only the GTK3 test app, started by the system Python."""
    directory = config_home / "glasshand"
    directory.mkdir(mode=0o700, parents=True)
    argv = app_argv("keylog_gtk3.py", display, out)
    assert (APPS_DIR / "keylog_gtk3.py").is_file()
    text = (
        f"[apps.{APP_NAME}]\n"
        f"wm_class = {json.dumps(WM_CLASS)}\n"
        f"exe = {json.dumps(str(Path(SYSTEM_PYTHON).resolve()))}\n"
        f"launch = {json.dumps(argv)}\n"
    )
    fd = os.open(directory / "config.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def test_launch_exposes_a_gtk3_app_without_any_global_switch(
    x_display: str, tmp_path: Path, gtk_app_factory: Callable[..., object]
) -> None:
    del gtk_app_factory  # only its skip gate: the isolated session of ci-integration.sh
    assert asyncio.run(read_is_enabled()) is False, (
        "org.a11y.Status.IsEnabled is true in the isolated session; this test needs it false "
        "from the start (empty XDG_CONFIG_HOME, no dconf database)"
    )

    # Control: the same app with NO_AT_BRIDGE=1 never registers on the AT-SPI bus.
    control_out = tmp_path / "control.jsonl"
    control_env = app_env(os.environ, x_display)
    del control_env["GNOME_ACCESSIBILITY"]
    control_env["NO_AT_BRIDGE"] = "1"
    control = subprocess.Popen(  # noqa: S603 - fixed argv: system python and a repo script
        app_argv("keylog_gtk3.py", x_display, control_out),
        env=control_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        control_pid = int(wait_ready(control, control_out)["pid"])
        time.sleep(ABSENT_SETTLE_S)
        assert not listed(control_pid), "NO_AT_BRIDGE=1 did not keep the app off the AT-SPI bus"
    finally:
        stop_pid(control.pid)
        control.wait(timeout=10)

    # The bridge's launch tool gives the child the per-app environment.
    app_out = tmp_path / "launched.jsonl"
    env = bridge_env(tmp_path, x_display)
    write_config(Path(env["XDG_CONFIG_HOME"]), x_display, app_out)
    stderr = tmp_path / "bridge.stderr"
    server = McpProcess([sys.executable, "-m", "glasshand", "serve"], env, stderr, cwd=ROOT)
    launched_pid: int | None = None
    try:
        server.initialize(timeout_s=30)
        result = server.call_tool("launch", {"app": APP_NAME}, timeout_s=30)
        text = McpProcess.text(result)
        log = stderr.read_text(errors="replace") if stderr.exists() else ""
        assert not result.get("isError"), f"{text}\n{log}"
        launched_pid = ready_pid(app_out)
        assert wait_listed(launched_pid), "the launched GTK3 app never appeared on the AT-SPI bus"
        assert asyncio.run(read_is_enabled()) is False, "IsEnabled changed during the test"
    finally:
        server.kill()
        if launched_pid is not None:
            stop_pid(launched_pid)
