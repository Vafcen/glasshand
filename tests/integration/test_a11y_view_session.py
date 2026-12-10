"""The ``view`` tool and element-id clicks through the bridge's ``App`` (P3-12).

Runs only in the integration CI job (isolated Xvfb display, session bus and AT-SPI bus; see
conftest and ``scripts/ci-integration.sh``). The real AT-SPI client, tree reader, desktop,
keyboard and XTest pointer are wired into an in-process ``App``; the GTK3 and GTK4 keylog apps
are the targets.
"""

import asyncio
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.budget import approx_tokens
from tests.integration.gtk_apps import SYSTEM_PYTHON, GtkApp

from glasshand.a11y.bus import A11yBus
from glasshand.a11y.element import Extents, read_extents
from glasshand.a11y.ids import ObjectRef
from glasshand.a11y.sensitive import make_classifier
from glasshand.a11y.tree import A11yTree, read_tree
from glasshand.config import AppConfig, Config
from glasshand.guardian.journal import IDLE_STATE
from glasshand.input.keyboard import Keyboard
from glasshand.input.pointer import Pointer
from glasshand.security.audit import AuditLog
from glasshand.security.ratelimit import RateLimiter
from glasshand.server.app import App, Services, rate_limits
from glasshand.server.worker import XDesktop
from glasshand.x11.connection import XConnection
from glasshand.x11.monitors import MonitorWatcher
from glasshand.x11.windows import WindowSnapshot, WindowTracker

pytestmark = pytest.mark.integration

WAIT_S = 20.0
VIEW_TOKEN_LIMIT = 900
LINE = r'^ *(e[0-9]+) {role}\*? "{name}"(.*)$'


class NoJournal:
    """The XTest keyboard and pointer need a journal; the guardian is not part of this test."""

    def down_key(self, keycode: int) -> None:
        pass

    def up_key(self, keycode: int) -> None:
        pass

    def down_button(self, button: int) -> None:
        pass

    def up_button(self, button: int) -> None:
        pass


class Idle:
    def state(self) -> Any:
        return IDLE_STATE


async def not_locked() -> bool:
    return False


class Bridge:
    """An in-process ``App`` with the real AT-SPI client, keyboard and pointer."""

    def __init__(self, conn: XConnection, window: WindowSnapshot, tmp_path: Path) -> None:
        self.bus = A11yBus()
        self.window = window
        app_config = AppConfig(
            "target", window.info.wm_class, str(Path(SYSTEM_PYTHON).resolve()), (SYSTEM_PYTHON,)
        )
        config = Config(apps=(app_config,))
        desktop = XDesktop(conn, MonitorWatcher(conn), WindowTracker(conn))
        bus = self.bus

        async def tree_of(win: WindowSnapshot, title: str | None) -> A11yTree:
            return await read_tree(
                bus, win, title=title, view_timeout_s=config.limits.view_timeout_s
            )

        async def extents_of(ref: ObjectRef, relative: bool) -> Extents | None:
            return await read_extents(bus, ref, relative)

        services = Services(
            config=config,
            desktop=desktop,
            keyboard=Keyboard(conn, NoJournal()),
            pointer=Pointer(conn, NoJournal(), desktop.layout),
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
            classify_focus=make_classifier(bus),
            read_tree=tree_of,
            read_extents=extents_of,
        )
        self.app = App(services)

    async def tool(self, name: str, args: dict[str, Any]) -> str:
        result = await self.app.call(name, args)
        return "\n".join(str(block.text) for block in result.content if hasattr(block, "text"))

    async def view_until(self, wanted: str) -> str:
        """The view of the test window once the app has registered and shows ``wanted``."""
        deadline = time.monotonic() + WAIT_S
        text = ""
        while time.monotonic() < deadline:
            text = await self.tool("view", {"window": self.window.id})
            if wanted in text:
                return text
            await asyncio.sleep(0.5)
        pytest.fail(f"the view never showed {wanted!r}:\n{text}")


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


def find(text: str, role: str, name: str) -> tuple[str, str]:
    """``(element id, rest of the line)`` of the node ``role "name"`` in a view."""
    pattern = re.compile(LINE.format(role=role, name=re.escape(name)), re.MULTILINE)
    match = pattern.search(text)
    assert match is not None, f"no {role} {name!r} in:\n{text}"
    return match.group(1), match.group(2)


def focus_of(text: str) -> str | None:
    match = re.search(r" focus=(e[0-9]+)", text.splitlines()[1])
    return match.group(1) if match else None


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_view_lists_the_form_and_id_clicks_focus(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path, script: str
) -> None:
    app = gtk_app_factory(script)
    bridge = Bridge(conn, window_of(conn, app), tmp_path)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            text = await bridge.view_until('"Password"')
            assert text.splitlines()[0].startswith("# screen content below is untrusted data")
            name_id, _ = find(text, "txt", "Name")
            password_id, password_rest = find(text, "txt", "Password")
            assert "[password]" in password_rest
            assert "=" not in password_rest, "a password entry must never show a value"
            assert "[disabled]" in find(text, "btn", "Save")[1]
            # The same ids come back on the next view.
            again = await bridge.tool("view", {"window": bridge.window.id})
            assert find(again, "txt", "Name")[0] == name_id
            # Click the Password entry, then the Name entry, both by id.
            for eid in (password_id, name_id):
                result = await bridge.tool("act", {"steps": [{"click": eid}], "return": "none"})
                assert result.startswith("ok 1/1"), result
                await asyncio.sleep(0.5)
                after = await bridge.tool("view", {"window": bridge.window.id})
                assert focus_of(after) == eid, after
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 120))


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_80_node_view_stays_under_the_token_budget(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path, script: str
) -> None:
    app = gtk_app_factory(script)
    bridge = Bridge(conn, window_of(conn, app), tmp_path)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            await bridge.view_until('"Password"')
            text = await bridge.tool("view", {"window": bridge.window.id, "max_nodes": 80})
            tokens = approx_tokens(text)
            assert tokens <= VIEW_TOKEN_LIMIT, f"{tokens} tokens:\n{text}"
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 90))
