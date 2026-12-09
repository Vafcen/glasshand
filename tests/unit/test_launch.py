"""Unit tests for server/launch.py: fixed argv, reduced environment, detached stdio."""

import json
import os
import sys
import time
from pathlib import Path

import pytest

from glasshand.config import AppConfig
from glasshand.server import launch
from glasshand.server.launch import A11Y_ENVIRONMENT, Launcher, child_environment

# A harmless stand-in for an app: it reports its environment, stdio and session, then exits.
PROBE = """
import json, os, sys
info = {
    "env": dict(os.environ),
    "stdin": os.readlink("/proc/self/fd/0"),
    "stdout": os.readlink("/proc/self/fd/1"),
    "fds": sorted(int(fd) for fd in os.listdir("/proc/self/fd")),
    "own_session": os.getsid(0) == os.getpid(),
}
with open(sys.argv[1] + ".tmp", "w") as out:
    json.dump(info, out)
os.replace(sys.argv[1] + ".tmp", sys.argv[1])
"""


def test_child_environment_is_a_fixed_set() -> None:
    parent = {
        "HOME": "/home/u",
        "PATH": "/usr/bin",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1/bus",
        "NO_AT_BRIDGE": "1",
        "DISPLAY": ":0",
        "LD_PRELOAD": "/opt/evil.so",
        "SECRET_TOKEN": "x",
    }
    env = child_environment(":99", parent)
    assert env == {
        "HOME": "/home/u",
        "PATH": "/usr/bin",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1/bus",
        "DISPLAY": ":99",
        **A11Y_ENVIRONMENT,
    }


def test_a11y_switches_override_the_parent_and_the_parent_is_untouched() -> None:
    parent = {
        "NO_AT_BRIDGE": "1",
        "GNOME_ACCESSIBILITY": "0",
        "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "0",
        "ACCESSIBILITY_ENABLED": "0",
    }
    snapshot = dict(parent)
    env = child_environment(":99", parent)
    assert env == {"DISPLAY": ":99", **A11Y_ENVIRONMENT}
    assert A11Y_ENVIRONMENT == {
        "GNOME_ACCESSIBILITY": "1",
        "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "1",
        "ACCESSIBILITY_ENABLED": "1",
    }
    assert parent == snapshot


def test_no_at_bridge_is_dropped_even_if_it_were_passed_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(launch, "PASSED_THROUGH", (*launch.PASSED_THROUGH, "NO_AT_BRIDGE"))
    env = child_environment(":99", {"NO_AT_BRIDGE": "1", "HOME": "/home/u"})
    assert "NO_AT_BRIDGE" not in env
    assert env["HOME"] == "/home/u"


def test_the_bridge_environment_is_not_modified(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GNOME_ACCESSIBILITY", raising=False)
    Launcher(":99", os.environ)
    assert "GNOME_ACCESSIBILITY" not in os.environ


def wait_for(path: Path) -> dict[str, object]:
    deadline = time.monotonic() + 10
    while not path.exists():
        assert time.monotonic() < deadline, "the probe did not run"
        time.sleep(0.02)
    info: dict[str, object] = json.loads(path.read_text())
    return info


def test_start_runs_the_fixed_argv_detached(tmp_path: Path) -> None:
    out = tmp_path / "probe.json"
    app = AppConfig("probe", "probe", sys.executable, (sys.executable, "-I", "-c", PROBE, str(out)))
    launcher = Launcher(":99", {"PATH": "/usr/bin", "NO_AT_BRIDGE": "1"})
    launcher.start(app)
    info = wait_for(out)
    env = info["env"]
    assert isinstance(env, dict)
    assert env["DISPLAY"] == ":99"
    assert env["GNOME_ACCESSIBILITY"] == "1"
    assert "NO_AT_BRIDGE" not in env
    assert env["QT_LINUX_ACCESSIBILITY_ALWAYS_ON"] == "1"
    assert env["ACCESSIBILITY_ENABLED"] == "1"
    assert "--force-renderer-accessibility" not in app.launch  # nothing is added to the argv
    assert info["stdin"] == "/dev/null"
    assert info["stdout"] == "/dev/null"
    assert info["own_session"] is True
    fds = info["fds"]
    assert isinstance(fds, list)
    assert len(fds) <= 4  # 0-2 plus the descriptor listdir itself opened

    # Starting again reaps the first child once it has exited.
    first = launcher._children[0]
    first.wait(timeout=10)
    second_out = tmp_path / "probe2.json"
    app2 = AppConfig("probe", "probe", sys.executable, (*app.launch[:-1], str(second_out)))
    launcher.start(app2)
    assert first not in launcher._children
    wait_for(second_out)
    launcher._children[0].wait(timeout=10)
