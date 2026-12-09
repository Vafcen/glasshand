"""Guardian entry point: ``glasshand serve`` (DESIGN.md §1.1; THREAT_MODEL.md §5.1, §5.3).

``serve`` is what the MCP client runs. In order, it:

1. installs the no-network guard;
2. reads ``DISPLAY`` (the only place that does) and accepts only a local display (``:N``);
3. loads the configuration (a bad or unsafe file refuses the start);
4. opens its own X connection and runs the startup cleanup (``release_everything`` from the
   journal mirror: mirrored keys, every modifier, buttons 1-3);
5. grabs the stop hotkeys on that connection (both failing refuses the start), starts the stop
   file watcher and, on a second X connection, the user-activity monitor;
6. spawns the worker through the :class:`~glasshand.guardian.supervisor.Supervisor`, passing the
   display explicitly; the journal-driven release goes over the guardian's X connection.

Emergency stop (hotkey, stop file, or a watcher that fails): every journaled key is released,
then everything else (``release_everything``), the stop is latched and audited, and the guardian
keeps running. The worker learns it through the journal's ``STATE`` reply and refuses every
later action with ``STOPPED``; ``status`` still answers. User activity reaches the worker the
same way. Everything here runs on the supervisor loop's thread, the only user of the X
connections.
"""

import os
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final, Protocol

from glasshand.config import ConfigError, load_config
from glasshand.errors import GlasshandError
from glasshand.guardian.activity import ActivityMonitor
from glasshand.guardian.cleanup import ReleaseTarget, release_everything
from glasshand.guardian.hotkey import HotkeyError, HotkeyGrabber
from glasshand.guardian.journal import GuardianState, Item, JournalError, default_mirror_path
from glasshand.guardian.stopfile import StopFileError, StopWatcher, stop_file_path
from glasshand.guardian.supervisor import (
    ProcessSpawner,
    Supervisor,
    SupervisorConfig,
    worker_argv,
)
from glasshand.security import nonet
from glasshand.security.audit import AuditLog, SecurityEvent
from glasshand.x11.connection import XConnection, XConnectionError

LOCAL_DISPLAY_RE: Final = re.compile(r":[0-9]{1,4}(\.[0-9]{1,2})?")
"""A local display (``:N`` or ``:N.S``); a host part would mean TCP."""

EXIT_SETUP_FAILED: Final = 1


class Poller(Protocol):
    """A watcher that reports an event when polled (hotkey grabber, stop file watcher)."""

    def poll(self) -> bool: ...


class Activity(Protocol):
    """``ActivityMonitor``."""

    def poll(self) -> None: ...

    def user_active(self, now: float | None = None) -> bool: ...


class Holder(Protocol):
    """The part of the supervisor the guardian needs during an emergency stop."""

    def release_held(self) -> bool: ...


def release_items(conn: ReleaseTarget, items: frozenset[Item]) -> None:
    """Release journaled keys and buttons over ``conn``; raise if any release failed.

    Every item is attempted even after a failure. Raising keeps the items journaled (and in the
    mirror), so the supervisor retries and a later start still releases them.
    """
    failed = 0
    for item in sorted(items):
        try:
            if item.kind == "key":
                conn.fake_key(item.code, False)
            else:
                conn.fake_button(item.code, False)
        except Exception:  # keep going: every other key must still be released
            failed += 1
    if failed:
        msg = f"{failed} of {len(items)} journaled keys/buttons could not be released"
        raise RuntimeError(msg)


class Guardian:
    """Stop and activity watchers plus the state answered to the worker's ``STATE``."""

    def __init__(  # noqa: PLR0913 - one argument per watcher and sink
        self,
        conn: ReleaseTarget,
        mirror: Path,
        *,
        hotkeys: Poller,
        stop_file: Poller,
        activity: Activity,
        audit: AuditLog,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self._conn = conn
        self._mirror = mirror
        self._pollers: dict[str, Poller] = {"hotkey": hotkeys, "stop file": stop_file}
        self._activity: Activity | None = activity
        self._audit = audit
        self._log = log if log is not None else _stderr
        self._holder: Holder | None = None
        self._stopped = False

    @property
    def stopped(self) -> bool:
        """Whether an emergency stop happened (latched)."""
        return self._stopped

    def attach(self, holder: Holder) -> None:
        """Give the guardian the supervisor, whose journaled keys a stop releases first."""
        self._holder = holder

    def state(self) -> GuardianState:
        """The answer to the worker's ``STATE`` request."""
        active = self._activity is not None and self._activity.user_active()
        return GuardianState(stopped=self._stopped, user_active=active)

    def release(self, items: frozenset[Item]) -> None:
        """The supervisor's journal-driven release, over the guardian's own X connection."""
        release_items(self._conn, items)

    def tick(self) -> None:
        """Poll every watcher once. A watcher that fails is dropped and stops the bridge."""
        for source, poller in list(self._pollers.items()):
            try:
                fired = poller.poll()
            except Exception as exc:  # fail closed: a dead watcher cannot stop the bridge later
                del self._pollers[source]
                self._log(f"{source} watcher failed ({exc!r})")
                self.emergency_stop(f"{source} failure")
                continue
            if fired:
                self.emergency_stop(source)
        if self._activity is not None:
            try:
                self._activity.poll()
            except Exception as exc:  # fail closed, as above
                self._activity = None
                self._log(f"activity monitor failed ({exc!r})")
                self.emergency_stop("activity failure")

    def emergency_stop(self, source: str) -> None:
        """Latch the stop and release everything (idempotent)."""
        if self._stopped:
            return
        self._stopped = True
        self._log(f"emergency stop ({source}): released everything; restart to clear it")
        held_ok = self._holder.release_held() if self._holder is not None else True
        try:
            report = release_everything(self._conn, self._mirror)
            failures = report.failures
        except Exception as exc:  # release_everything counts failures; this is the last resort
            self._log(f"release after the stop failed ({exc!r})")
            failures = 1
        if failures or not held_ok:
            self._log("some keys could not be released; run 'glasshand release'")
        try:
            self._audit.record_security(SecurityEvent.STOP, source)
            self._audit.record_security(SecurityEvent.FORCED_RELEASE, source)
        except OSError as exc:
            self._log(f"audit log write failed ({exc!r})")


def _stderr(message: str) -> None:
    sys.stderr.write(f"glasshand guardian: {message}\n")


def _fail(message: str) -> int:
    _stderr(message)
    return EXIT_SETUP_FAILED


def serve(environ: Mapping[str, str] | None = None) -> int:
    """Run the guardian until the worker is gone; return the process exit code."""
    nonet.install()
    env = os.environ if environ is None else environ
    display = env.get("DISPLAY", "")
    if not LOCAL_DISPLAY_RE.fullmatch(display):
        return _fail(f"DISPLAY must name a local X display such as ':0', got {display!r}")
    try:
        config = load_config()
        mirror = default_mirror_path(dict(env))
        stop_path = stop_file_path(dict(env))
    except (ConfigError, JournalError, StopFileError) as exc:
        return _fail(f"refusing to start: {exc}")
    timeout = config.limits.x_request_timeout_s
    try:
        conn = XConnection.open(display, timeout_s=timeout)
    except XConnectionError as exc:
        return _fail(f"refusing to start: {exc}")
    activity_conn: XConnection | None = None
    try:
        report = release_everything(conn, mirror)
        if report.failures:
            _stderr(f"startup cleanup: {report.failures} releases failed")
        grabber = HotkeyGrabber(conn, config.hotkeys.stop)
        try:
            grabber.start()
        except HotkeyError as exc:
            return _fail(f"refusing to start: {exc}")
        for warning in grabber.warnings:
            _stderr(warning)
        activity_conn = XConnection.open(display, timeout_s=timeout)
        activity_conn.select_input_events()
        guardian = Guardian(
            conn,
            mirror,
            hotkeys=grabber,
            stop_file=StopWatcher(stop_path),
            activity=ActivityMonitor(activity_conn),
            audit=AuditLog(),
        )
        notices = [arg for warning in grabber.warnings for arg in ("--notice", warning)]

        def argv(fd: int) -> list[str]:
            return [*worker_argv(fd), "--display", display, *notices]

        supervisor = Supervisor(
            ProcessSpawner(argv),
            guardian.release,
            mirror,
            config=SupervisorConfig(max_hold_ms=config.limits.key_held_timeout_s * 1000),
            state=guardian.state,
            tick=guardian.tick,
        )
        guardian.attach(supervisor)
        return supervisor.run()
    except (XConnectionError, GlasshandError) as exc:
        return _fail(f"refusing to start: {exc}")
    finally:
        if activity_conn is not None:
            activity_conn.close()
        conn.close()
