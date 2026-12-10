"""Session guards O2-O4 (QUALITY.md 4.2), active only inside scripts/ci-integration.sh.

They wrap the whole ``integration or regression`` run. ``GLASSHAND_TEST_DISPLAY`` is the
gate: it is set only by the CI script, whose session bus, XDG directories and display are
isolated. When it is unset (a developer machine, the unit job) they do nothing, so the
real session bus, gsettings and processes are never touched.

A violation raises at teardown; pytest then reports a teardown error and exits non-zero.
"""

import os
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.a11y_guard import (
    DBUS_MONITOR_MATCH_RULES,
    DCONF_WRITER_INTERFACE,
    INTERFACE_SCHEMA,
    a11y_schemas,
    diff_snapshots,
    find_forbidden_dbus_calls,
    find_processes,
)
from tests.display_guard import UnsafeDisplayError, resolve_test_display

_ORCA_SAMPLE_SECONDS = 0.5
_MONITOR_STARTUP_SECONDS = 0.5


def _isolated_session() -> bool:
    # Both markers: the test display and the flag only scripts/ci-integration.sh sets inside its
    # fresh dbus-run-session, so gsettings and dbus-monitor never run on a real session bus.
    if os.environ.get("GLASSHAND_ISOLATED_SESSION") != "1":
        return False
    try:
        return resolve_test_display(os.environ) is not None
    except UnsafeDisplayError:
        return False  # tests/integration/conftest.py fails the tests with the reason


def _gsettings(*args: str) -> str:
    # Read-only subcommands only (list-schemas, list-recursively), on the isolated session.
    result = subprocess.run(  # noqa: S603 - fixed argv, read-only, CI session only
        ["gsettings", *args],  # noqa: S607 - resolved from the CI PATH
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return result.stdout


def _settings_snapshot() -> str:
    schemas = a11y_schemas(_gsettings("list-schemas").splitlines())
    if INTERFACE_SCHEMA not in schemas:
        msg = f"{INTERFACE_SCHEMA} is not installed: add gsettings-desktop-schemas to CI"
        raise RuntimeError(msg)
    return "".join(_gsettings("list-recursively", schema) for schema in schemas)


class _OrcaSampler:
    """Looks for an ``orca`` process every half second while the session runs (O4)."""

    def __init__(self) -> None:
        self.sightings: set[int] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.sightings.update(find_processes("orca"))
            self._stop.wait(_ORCA_SAMPLE_SECONDS)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self.sightings.update(find_processes("orca"))


@pytest.fixture(scope="session", autouse=True)
def a11y_session_guard() -> Iterator[None]:
    """O2, O3 and O4 around the whole isolated test session."""
    if not _isolated_session():
        yield
        return

    before = _settings_snapshot()
    sampler = _OrcaSampler()
    sampler.start()
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "dbus-monitor.log"
        with log.open("wb") as sink:
            # stdbuf -oL: dbus-monitor writes to a file, which is block-buffered by default.
            monitor = subprocess.Popen(  # noqa: S603 - fixed argv, isolated session bus
                ["stdbuf", "-oL", "dbus-monitor", "--session", *DBUS_MONITOR_MATCH_RULES],  # noqa: S607
                stdout=sink,
                stderr=subprocess.STDOUT,
            )
        time.sleep(_MONITOR_STARTUP_SECONDS)
        if monitor.poll() is not None:
            sampler.stop()
            pytest.fail(
                f"dbus-monitor exited early: {log.read_text(errors='replace')}", pytrace=False
            )

        yield

        time.sleep(_MONITOR_STARTUP_SECONDS)  # let the monitor drain the last messages
        died = monitor.poll() is not None
        if not died:
            monitor.terminate()
        monitor.wait(timeout=10)
        output = log.read_text(errors="replace")

    sampler.stop()
    after = _settings_snapshot()

    problems: list[str] = []
    if died:
        problems.append("O2: dbus-monitor died during the session, so it proved nothing")
    forbidden = find_forbidden_dbus_calls(output)
    if os.environ.get("GLASSHAND_GNOME"):  # real GNOME apps save their window size, through dconf
        forbidden = [call for call in forbidden if DCONF_WRITER_INTERFACE not in call]
    problems += [f"O2: forbidden D-Bus call: {call}" for call in forbidden]
    problems += [f"O3: {line}" for line in diff_snapshots(before, after)]
    problems += [f"O4: orca process seen (pid {pid})" for pid in sorted(sampler.sightings)]
    if problems:
        pytest.fail("accessibility guard violated:\n" + "\n".join(problems), pytrace=False)
