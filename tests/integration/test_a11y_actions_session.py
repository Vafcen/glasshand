"""Element actions through the bridge's ``App``: DoAction, InsertText and ``wait until`` (P3-08/09).

Runs only in the integration CI job (isolated Xvfb display, session bus and AT-SPI bus; see
conftest and ``scripts/ci-integration.sh``). The real AT-SPI client, tree reader, classifier,
keyboard and pointer are wired into an in-process ``App``. The GTK test apps log every key and
pointer-button event they receive, so "no key event" and "no pointer click" are checked on the
receiving side.
"""

import asyncio
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from tests.integration.gtk_apps import SYSTEM_PYTHON, GtkApp, read_events
from tests.integration.test_a11y_view_session import (
    Bridge,
    find,
    window_of,
)

from glasshand.a11y.actions import ElementOps
from glasshand.config import AppConfig, Config
from glasshand.server.app import App
from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

SETTLE_S = 0.6
PASSWORD_TEXT = "hunter2-secret"  # noqa: S105 - text the bridge must never type


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def with_elements(bridge: Bridge, script: str) -> None:
    """Add the element service, and allow the dialogs of the app (their WM_CLASS may differ)."""
    stem = script.removesuffix(".py")
    names = {script, stem, stem.replace("_", "-"), f"glasshand-{stem.replace('_', '-')}"}
    exe = str(Path(SYSTEM_PYTHON).resolve())
    old = bridge.app._s
    extra = tuple(AppConfig(f"dlg-{n}", n, exe, (SYSTEM_PYTHON,)) for n in sorted(names))
    config = Config(apps=(*old.config.apps, *extra))
    bridge.app = App(replace(old, config=config, elements=ElementOps(bridge.bus)))


def events(app: GtkApp, kinds: tuple[str, ...]) -> list[dict[str, Any]]:
    """Events of ``kinds`` once none has arrived for ``SETTLE_S`` (the logger is asynchronous)."""
    last, stable = -1, time.monotonic()
    while time.monotonic() - stable < SETTLE_S:
        count = len(read_events(app.out))
        if count != last:
            last, stable = count, time.monotonic()
        time.sleep(0.05)
    return [e for e in read_events(app.out) if e["event"] in kinds]


async def act(bridge: Bridge, *steps: dict[str, Any]) -> str:
    return await bridge.tool("act", {"steps": list(steps), "return": "none"})


async def view(bridge: Bridge) -> str:
    await asyncio.sleep(0.4)  # stay clear of the view rate limit
    return await bridge.tool("view", {"window": bridge.window.id})


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_into_inserts_text_without_key_events_and_save_uses_the_action(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path, script: str
) -> None:
    app = gtk_app_factory(script)
    bridge = Bridge(conn, window_of(conn, app), tmp_path)
    with_elements(bridge, script)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            text = await bridge.view_until('"Password"')
            name_id, _ = find(text, "txt", "Name")
            password_id, _ = find(text, "txt", "Password")
            save_id, _ = find(text, "btn", "Save")
            # Save is disabled while the name is empty: refused, nothing sent.
            out = await act(bridge, {"click": save_id})
            assert "INVALID_ARGS" in out and "disabled" in out, out
            # The P3-08 acceptance: InsertText, so the app receives no key event at all.
            assert (await act(bridge, {"type": "se\u00f1or", "into": name_id})).startswith("ok"), (
                out
            )
            assert events(app, ("press", "release")) == []
            _, rest = find(await view(bridge), "txt", "Name")
            assert '="se\u00f1or' in rest, rest
            # The password entry is refused and nothing changes.
            out = await act(bridge, {"type": PASSWORD_TEXT, "into": password_id})
            assert "PASSWORD_FIELD" in out and PASSWORD_TEXT not in out, out
            assert events(app, ("press", "release")) == []
            _, rest = find(await view(bridge), "txt", "Password")
            assert "=" not in rest, rest
            # Save is enabled now; clicking it by id goes through Action.DoAction.
            out = await act(bridge, {"click": save_id})
            assert out.startswith("ok"), out
            assert events(app, ("button_press", "button_release")) == []
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 120))


@pytest.mark.parametrize("script", ["keylog_gtk3.py", "keylog_gtk4.py"])
def test_wait_until_a_dialog_element_appears_and_a_missing_one_times_out(
    gtk_app_factory: Callable[..., GtkApp], conn: XConnection, tmp_path: Path, script: str
) -> None:
    app = gtk_app_factory(script)
    bridge = Bridge(conn, window_of(conn, app), tmp_path)
    with_elements(bridge, script)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            text = await bridge.view_until("Save As...")
            opener_id, _ = find(text, "btn", "Save As...")
            out = await act(bridge, {"click": opener_id})
            assert out.startswith("ok"), out
            assert events(app, ("button_press", "button_release")) == []  # DoAction, no pointer
            out = await act(bridge, {"wait": {"until": {"query": "File name"}, "timeout": 8000}})
            assert out.startswith("ok"), out
            started = time.monotonic()
            out = await act(
                bridge, {"wait": {"until": {"query": "No such element"}, "timeout": 800}}
            )
            assert "TIMEOUT" in out, out
            assert time.monotonic() - started < 3
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 120))
