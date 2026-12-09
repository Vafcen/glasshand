"""Typing into password fields through the bridge's ``act`` (THREAT_MODEL.md §5.4).

Runs only in the integration CI job (isolated Xvfb display, session bus and AT-SPI bus; see
conftest and ``scripts/ci-integration.sh``). The real AT-SPI classifier and the real XTest
keyboard are wired into an in-process ``App``; the GTK test apps log every key event they get,
so "refused" is checked on the receiving side: no key event may reach the app.
"""

import asyncio
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.integration.gtk_apps import SYSTEM_PYTHON, GtkApp, read_events

from glasshand.a11y.bus import A11yBus
from glasshand.a11y.sensitive import make_classifier
from glasshand.config import AppConfig, Config
from glasshand.guardian.journal import IDLE_STATE
from glasshand.input.keyboard import Keyboard
from glasshand.security.audit import AuditLog
from glasshand.security.ratelimit import RateLimiter
from glasshand.server.app import App, Services, rate_limits
from glasshand.server.worker import XDesktop
from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorWatcher
from glasshand.x11.windows import WindowSnapshot, WindowTracker

pytestmark = pytest.mark.integration

WAIT_S = 15.0
SETTLE_S = 0.5
PASSWORD_TEXT = "hunter2-secret"  # noqa: S105 - text the bridge must never type


class NoJournal:
    """The XTest keyboard needs a journal; the guardian is not part of this test."""

    def down_key(self, keycode: int) -> None:
        pass

    def up_key(self, keycode: int) -> None:
        pass


class Idle:
    def state(self) -> Any:
        return IDLE_STATE


async def not_locked() -> bool:
    return False


class Bridge:
    """An in-process ``App`` with the real classifier, keyboard and desktop."""

    def __init__(self, conn: XConnection, window: WindowSnapshot, tmp_path: Path) -> None:
        self.bus = A11yBus()
        self.classify = make_classifier(self.bus)
        self.window = window
        app_config = AppConfig(
            "target", window.info.wm_class, str(Path(SYSTEM_PYTHON).resolve()), (SYSTEM_PYTHON,)
        )
        config = Config(apps=(app_config,))
        desktop = XDesktop(conn, MonitorWatcher(conn), WindowTracker(conn))
        services = Services(
            config=config,
            desktop=desktop,
            keyboard=Keyboard(conn, NoJournal()),
            pointer=SimpleNamespace(),
            screenshots=SimpleNamespace(),
            thumbnail=lambda _monitor: None,
            guardian=Idle(),
            launcher=SimpleNamespace(),
            audit=AuditLog(tmp_path / "audit.jsonl"),
            limiter=RateLimiter(rate_limits(config.limits)),
            stop_file=tmp_path / "STOP",
            screen_locked=not_locked,
            clock=time.monotonic,
            sleep=time.sleep,
            classify_focus=self.classify,
        )
        self.app = App(services)
        self.audit_path = tmp_path / "audit.jsonl"

    async def act(self, steps: list[dict[str, Any]]) -> str:
        result = await self.app.call("act", {"steps": steps, "return": "none"})
        first = result.content[0]
        return str(first.text)  # type: ignore[union-attr]


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def window_of(conn: XConnection, app: GtkApp) -> WindowSnapshot:
    tracker = WindowTracker(conn)
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        for window in tracker.list_windows(MonitorWatcher(conn).layout):
            if window.xid == app.window:
                return window
        time.sleep(0.1)
    pytest.fail("the window manager never listed the test app's window")


def key_events(app: GtkApp) -> list[dict[str, Any]]:
    """Key events once none has arrived for ``SETTLE_S`` (the logger is asynchronous)."""
    last, stable = -1, time.monotonic()
    while time.monotonic() - stable < SETTLE_S:
        count = len(read_events(app.out))
        if count != last:
            last, stable = count, time.monotonic()
        time.sleep(0.05)
    return [e for e in read_events(app.out) if e["event"] in ("press", "release")]


async def focus_until_classified(bridge: Bridge) -> None:
    """Focus the window and wait until its focused element gets a verdict (apps register late).

    Escape is a navigation key and skips the classifier, so a successful act alone does not
    prove the tree is readable; the classifier itself is asked until it answers.
    """
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        text = await bridge.act([{"focus": bridge.window.id}, {"wait": 200}, {"key": "Escape"}])
        if text.startswith("ok") and await bridge.classify(bridge.window) is not None:
            return
        await asyncio.sleep(0.25)
    pytest.fail("the test app's focused element never became classifiable")


async def refused_and_untouched(bridge: Bridge, app: GtkApp, steps: list[dict[str, Any]]) -> None:
    before = len(key_events(app))
    text = await bridge.act(steps)
    assert "PASSWORD_FIELD" in text, text
    assert PASSWORD_TEXT not in text
    assert len(key_events(app)) == before, "a key event reached the app"
    assert PASSWORD_TEXT not in bridge.audit_path.read_text()


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_password_entry_is_refused_and_name_entry_works(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path, script: str
) -> None:
    app = gtk_app_factory(script)
    bridge = Bridge(conn, window_of(conn, app), tmp_path)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            await focus_until_classified(bridge)
            # The Name entry has the focus first: typing works and the app sees the keys.
            before = len(key_events(app))
            assert (await bridge.act([{"type": "abc"}])).startswith("ok"), "name entry refused"
            assert len(key_events(app)) > before
            # Tab moves to the Password entry (navigation keys are always allowed).
            assert (await bridge.act([{"key": "Tab"}])).startswith("ok")
            await asyncio.sleep(0.5)
            await refused_and_untouched(bridge, app, [{"type": PASSWORD_TEXT}])
            await refused_and_untouched(bridge, app, [{"key": "a"}])
            await refused_and_untouched(bridge, app, [{"key": "ctrl+v"}])
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 90))


def test_gcr_prompter_is_refused(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path
) -> None:
    app = gtk_app_factory("fake_prompt.py")
    bridge = Bridge(conn, window_of(conn, app), tmp_path)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            assert (await bridge.act([{"focus": bridge.window.id}])).startswith("ok")
            await refused_and_untouched(bridge, app, [{"type": PASSWORD_TEXT}])
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 60))
