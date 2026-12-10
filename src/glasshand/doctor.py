"""``glasshand doctor``: checks the setup and prints what the user needs to write the allowlist.

It only reads: it sends no input, grabs no key, opens no D-Bus connection and writes no file. The
report goes to the user's terminal, never to an agent, so it names every window's ``WM_CLASS``
and executable; it never prints a title.
"""

from collections.abc import Mapping

from glasshand.a11y.sanitize import untrusted
from glasshand.config import Config, ConfigError, load_config
from glasshand.errors import GlasshandError
from glasshand.guardian.serve import LOCAL_DISPLAY_RE
from glasshand.security import nonet
from glasshand.security.policy import WindowInfo, check_window
from glasshand.x11.connection import XConnection, XConnectionError
from glasshand.x11.monitors import MonitorLayout
from glasshand.x11.windows import WindowTracker

_TEXT_LIMIT = 4096  # a path is never cut short: it is copied into the config
_ENVIRONMENT = {
    "XDG_RUNTIME_DIR": "the server does not start without it",
    "DBUS_SESSION_BUS_ADDRESS": "without it every action fails with SCREEN_LOCKED",
}


def doctor(environ: Mapping[str, str]) -> int:
    """Print the report; return 0 if everything is in order, else 1."""
    nonet.install()
    problems = 0
    config = Config()
    try:
        config = load_config()
    except ConfigError as exc:
        problems += 1
        print(f"FAIL config: {exc}")
    else:
        names = ", ".join(app.name for app in config.apps) or "none"
        print(f"ok   config: allowed apps: {names}")
    for name, why in _ENVIRONMENT.items():
        if environ.get(name):
            print(f"ok   {name} is set")
        else:
            problems += 1
            print(f"FAIL {name} is not set: {why}")
    if environ.get("XDG_SESSION_TYPE") == "wayland":
        problems += 1
        print("FAIL session: this is Wayland; only X11 sessions are supported")
    display = environ.get("DISPLAY", "")
    if not LOCAL_DISPLAY_RE.fullmatch(display):
        print(f"FAIL DISPLAY must name a local X display such as ':0', got {display!r}")
        return 1
    try:
        conn = XConnection.open(display)
    except XConnectionError as exc:
        print(f"FAIL display: {exc}")
        return 1
    try:
        _report_display(conn, display, config)
    except GlasshandError as exc:
        print(f"FAIL display: {exc}")
        return 1
    finally:
        conn.close()
    return 1 if problems else 0


def _report_display(conn: XConnection, display: str, config: Config) -> None:
    layout = MonitorLayout.read(conn)
    monitors = ", ".join(f"{m.id} {m.width}x{m.height}+{m.x}+{m.y}" for m in layout.monitors)
    print(f"ok   display {display}: {monitors}")
    print("windows:")
    for window in WindowTracker(conn).list_windows(layout):
        print(_window_line(window.info, config))


def _window_line(info: WindowInfo, config: Config) -> str:
    decision = check_window(info, config.apps)
    verdict = "allowed" if decision.allowed else f"not allowed ({decision.reason})"
    exe = _quoted(info.exe) if info.exe is not None else "unknown"
    return f"     wm_class = {_quoted(info.wm_class)}  exe = {exe}  {verdict}"


def _quoted(text: str) -> str:
    """Text of another program, safe to print in the user's terminal, as a TOML string."""
    return f'"{untrusted(text, _TEXT_LIMIT)}"'
