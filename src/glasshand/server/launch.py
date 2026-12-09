"""Start allowlisted applications (DESIGN.md §3.6, §7; THREAT_MODEL.md §5.5 item 5).

The only module allowed to use ``subprocess`` (ruff per-file ignore in ``pyproject.toml``):

* the argv is the fixed ``launch`` list from the configuration; the agent only picks the app by
  name and can never add arguments; no shell is involved;
* the environment is rebuilt from a fixed set of variables, plus the explicit ``DISPLAY`` and
  the per-app accessibility variables of DESIGN.md §7, which affect only that child process.
  ``NO_AT_BRIDGE`` is never passed on. Nothing session-wide is touched: no desktop setting,
  no D-Bus property is written;
* stdin, stdout and stderr go to ``/dev/null`` (the MCP stdio must never reach an app), every
  other descriptor is closed and the child gets its own session, so the bridge's signals and
  exit do not take the app down with it.

Exited children are reaped on every later start, so they do not stay zombies.
"""

import subprocess
from collections.abc import Mapping
from typing import Final

from glasshand.config import AppConfig

PASSED_THROUGH: Final = (
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "DBUS_SESSION_BUS_ADDRESS",
)
"""Variables copied from the worker's environment when present; nothing else is."""

A11Y_ENVIRONMENT: Final = {
    "GNOME_ACCESSIBILITY": "1",
    "QT_LINUX_ACCESSIBILITY_ALWAYS_ON": "1",
    "ACCESSIBILITY_ENABLED": "1",
}
"""Per-app accessibility switches (DESIGN.md §7, strategy 2)."""


def child_environment(display: str, parent: Mapping[str, str]) -> dict[str, str]:
    """The environment of a launched app: the fixed set, ``DISPLAY`` and the a11y switches.

    Pure: ``parent`` is only read. The switches win over any value in ``parent``, and
    ``NO_AT_BRIDGE`` is dropped even if it were ever added to ``PASSED_THROUGH``, because it
    would stop GTK3 from registering on the AT-SPI bus.
    """
    env = {name: parent[name] for name in PASSED_THROUGH if name in parent}
    env["DISPLAY"] = display
    env.update(A11Y_ENVIRONMENT)
    env.pop("NO_AT_BRIDGE", None)
    return env


class Launcher:
    """Starts apps with a fixed argv and environment and reaps them when they exit."""

    def __init__(self, display: str, parent_env: Mapping[str, str]) -> None:
        self._env = child_environment(display, parent_env)
        self._children: list[subprocess.Popen[bytes]] = []

    def start(self, app: AppConfig) -> None:
        """Start ``app``; raises ``OSError`` if it cannot be executed."""
        self._reap()
        child = subprocess.Popen(  # noqa: S603 - fixed argv from the 0600 config, no shell
            list(app.launch),
            env=dict(self._env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        self._children.append(child)

    def _reap(self) -> None:
        self._children = [child for child in self._children if child.poll() is None]
