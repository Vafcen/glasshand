"""O5 (runtime tripwire) and O6 (no AT-SPI bus) against a real bridge, in the CI job.

Gated like every integration test: ``x_display`` skips unless ``scripts/ci-integration.sh`` set the
isolated display.

O5 runs in its own nested, throw-away session, never on the job's session bus: the test starts a
private ``dbus-daemon`` (minimal config, no service directories, so nothing is auto-started) and
an ``at-spi-bus-launcher`` inside it, with ``GSETTINGS_BACKEND=memory`` and fresh XDG directories
and no ``DISPLAY`` (the launcher would otherwise publish its bus address on the shared X root).
The bridge runs against that bus and the *test* flips ``ScreenReaderEnabled`` there. The launcher
turns ``toolkit-accessibility`` on as a side effect of that, so this must never happen on the main
session: the O2-O4 guards watch that one and have no exception for this test. Both daemons are
killed by process group (their PID) in ``finally``.
"""

import asyncio
import json
import os
import shutil
import signal
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

import pytest
from dbus_fast import Message, MessageFlag, MessageType, Variant
from dbus_fast.aio import MessageBus
from tests.e2e import running_bridge
from tests.mcp_stdio import McpProcess

pytestmark = pytest.mark.integration

STATUS_DEADLINE_S = 10.0
READY_DEADLINE_S = 15.0
LAUNCHER = Path("/usr/libexec/at-spi-bus-launcher")  # same path scripts/ci-integration.sh uses
PROPERTIES = "org.freedesktop.DBus.Properties"
BUS_CONFIG = """\
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={socket_dir}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


def status_of(server: McpProcess) -> str:
    return McpProcess.text(server.call_tool("status", {}))


def wait_for_status(server: McpProcess, wanted: str) -> str:
    deadline = time.monotonic() + STATUS_DEADLINE_S
    text = status_of(server)
    while wanted not in text:
        assert time.monotonic() < deadline, f"status never said {wanted!r}: {text}"
        time.sleep(0.1)
        text = status_of(server)
    return text


def a11y_call(member: str, *body: Any) -> Message:
    return Message(
        destination="org.a11y.Bus",
        path="/org/a11y/bus",
        interface=PROPERTIES,
        member=member,
        signature="ss" if member == "Get" else "ssv",
        body=list(body),
        flags=MessageFlag.NO_AUTOSTART,
    )


def nested_env(root: Path, **extra: str) -> dict[str, str]:
    """A fresh environment for the private daemons: no DISPLAY, no bus, memory gsettings."""
    runtime = root / "runtime"
    runtime.mkdir(mode=0o700, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(root),
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(root / "config"),
        "XDG_STATE_HOME": str(root / "state"),
        "XDG_CACHE_HOME": str(root / "cache"),
        "GSETTINGS_BACKEND": "memory",
        **extra,
    }


def _kill_group(proc: subprocess.Popen[Any]) -> None:
    """Terminate ``proc`` and the daemons it spawned (own session, so the group id is its PID)."""
    with suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()


async def _wait_for_a11y_bus(address: str, launcher: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + READY_DEADLINE_S
    while time.monotonic() < deadline:
        assert launcher.poll() is None, "at-spi-bus-launcher exited early"
        conn = await MessageBus(bus_address=address).connect()
        try:
            reply = await conn.call(
                Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member="NameHasOwner",
                    signature="s",
                    body=["org.a11y.Bus"],
                )
            )
        finally:
            conn.disconnect()
        if reply.body == [True]:
            return
        await asyncio.sleep(0.1)
    raise AssertionError("org.a11y.Bus never appeared on the private bus")


@contextmanager
def private_a11y_session(root: Path) -> Iterator[str]:
    """A private session bus with an AT-SPI bus launcher on it; yields the bus address."""
    daemon_path = shutil.which("dbus-daemon")
    if daemon_path is None or not LAUNCHER.exists():
        pytest.skip("dbus-daemon or /usr/libexec/at-spi-bus-launcher is not installed")
    sockets = root / "sockets"
    sockets.mkdir(mode=0o700)
    config = root / "bus.conf"
    config.write_text(BUS_CONFIG.format(socket_dir=sockets), encoding="utf-8")
    procs: list[subprocess.Popen[Any]] = []
    try:
        daemon = subprocess.Popen(  # noqa: S603 - fixed argv, private bus in a temp dir
            [daemon_path, f"--config-file={config}", "--nofork", "--print-address"],
            env=nested_env(root),
            stdout=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        procs.append(daemon)
        assert daemon.stdout is not None
        address = daemon.stdout.readline().strip()
        assert address.startswith("unix:"), f"dbus-daemon printed {address!r}"
        launcher = subprocess.Popen(  # noqa: S603 - fixed argv, private bus
            [str(LAUNCHER), "--launch-immediately"],
            env=nested_env(root, DBUS_SESSION_BUS_ADDRESS=address),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        procs.append(launcher)
        asyncio.run(asyncio.wait_for(_wait_for_a11y_bus(address, launcher), 30))
        yield address
    finally:
        for proc in reversed(procs):  # the launcher first, then the bus it lives on
            _kill_group(proc)


def flip_screen_reader(address: str, value: bool) -> bool:
    """The test's own ``Set`` of ``ScreenReaderEnabled`` on the private bus; returns the old one."""

    async def main() -> bool:
        conn = await MessageBus(bus_address=address).connect()
        try:
            reply = await conn.call(a11y_call("Get", "org.a11y.Status", "ScreenReaderEnabled"))
            assert reply.message_type is MessageType.METHOD_RETURN, reply.error_name
            previous: Any = reply.body[0].value
            assert isinstance(previous, bool)
            reply = await conn.call(
                a11y_call("Set", "org.a11y.Status", "ScreenReaderEnabled", Variant("b", value))
            )
            assert reply.message_type is MessageType.METHOD_RETURN, reply.error_name
            return previous
        finally:
            conn.disconnect()

    return asyncio.run(asyncio.wait_for(main(), 30))


def test_o5_screen_reader_turned_on_by_someone_else_stops_a11y(
    x_display: str, tmp_path: Path
) -> None:
    nested = tmp_path / "nested"
    nested.mkdir()
    with private_a11y_session(nested) as address:
        overrides = {"DBUS_SESSION_BUS_ADDRESS": address}
        with running_bridge(tmp_path, x_display, overrides) as bridge:
            assert "a11y: on" in status_of(bridge.server), bridge.log()
            assert flip_screen_reader(address, True) is False
            text = wait_for_status(bridge.server, "a11y: off (screen reader on)")
            assert "a11y: on" not in text
            audit = (tmp_path / "state" / "glasshand" / "audit.jsonl").read_text()
            trips = [e for e in map(json.loads, audit.splitlines()) if e.get("event") == "tripwire"]
            assert len(trips) == 1
            assert trips[0]["level"] == "security"
            # The bridge never reverts anything and never un-trips, even if the flag goes back.
            flip_screen_reader(address, False)
            time.sleep(1.0)
            assert "a11y: off (screen reader on)" in status_of(bridge.server)
            bridge.server.close_stdin()
            assert bridge.server.wait(20.0) == 0, bridge.log()


def test_o6_without_an_atspi_bus_the_bridge_starts_with_a11y_unavailable(
    x_display: str, tmp_path: Path
) -> None:
    dead = f"unix:path={tmp_path / 'no-such-bus'}"
    with running_bridge(tmp_path, x_display, {"DBUS_SESSION_BUS_ADDRESS": dead}) as bridge:
        status = status_of(bridge.server)
        assert status.startswith("glasshand "), bridge.log()
        assert "a11y: unavailable" in status
        assert "stopped: no" in status
        bridge.server.close_stdin()
        assert bridge.server.wait(20.0) == 0, bridge.log()
    assert not (tmp_path / "no-such-bus").exists()  # nothing was started or created there
