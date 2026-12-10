"""Keys are refused while a full-screen window of the shell covers the focused one (P4-01).

gnome-shell's modal dialogs (polkit and keyring prompts, the run dialog, the overview) may leave
the application below as the active window, while the shell grabs the keyboard and the pointer.
A second client that grabs them looks the same to X. So does, for a locker that does not grab, an
override-redirect InputOnly window over the whole screen. The real shell: ``tests/gnome``.
Runs only in the integration CI job.
"""

import asyncio
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.integration.gtk_apps import GtkApp, read_events
from tests.integration.test_a11y_view_session import Bridge, conn, window_of  # noqa: F401 - fixture
from Xlib import X
from Xlib.display import Display

from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration


def keys_of(app: GtkApp) -> list[str]:
    time.sleep(0.5)  # the app logs asynchronously
    return [e["text"] for e in read_events(app.out) if e["event"] == "press"]


@pytest.mark.parametrize("modal", ["keyboard", "pointer", "cover"])
def test_no_key_is_sent_while_the_shell_is_modal(
    modal: str,
    gtk_app_factory: Callable[..., GtkApp],
    conn: XConnection,  # noqa: F811 - the imported fixture
    x_display: str,
    tmp_path: Path,
) -> None:
    app = gtk_app_factory("keylog_gtk3.py")
    bridge = Bridge(conn, window_of(conn, app), tmp_path)
    display = Display(x_display)
    try:
        root = display.screen().root
        size = root.get_geometry()
        shell = root.create_window(
            0, 0, size.width, size.height, 0, 0, X.InputOnly, override_redirect=True
        )

        def enter() -> None:
            how = X.GrabModeAsync
            if modal == "keyboard":
                assert root.grab_keyboard(True, how, how, X.CurrentTime) == X.GrabSuccess
            elif modal == "pointer":
                grabbed = root.grab_pointer(True, 0, how, how, X.NONE, X.NONE, X.CurrentTime)
                assert grabbed == X.GrabSuccess
            else:
                shell.map()
            display.sync()

        def leave() -> None:
            display.ungrab_keyboard(X.CurrentTime)
            display.ungrab_pointer(X.CurrentTime)
            shell.unmap()
            display.sync()

        async def scenario() -> None:
            await bridge.bus.connect()
            try:
                await bridge.view_until('"Name"')
                typed = {"steps": [{"type": "a"}], "return": "none"}
                key = {"steps": [{"key": "Return"}], "return": "none"}
                assert (await bridge.tool("act", typed)).startswith("ok 1/1")
                assert keys_of(app) == ["a"]
                enter()
                for args in (typed, key):
                    refused = await bridge.tool("act", args)
                    assert "APP_NOT_ALLOWED" in refused and "would not get the keys" in refused, (
                        refused
                    )
                assert keys_of(app) == ["a"]
                leave()
                assert (await bridge.tool("act", typed)).startswith("ok 1/1")
                assert keys_of(app) == ["a", "a"]
            finally:
                await bridge.bus.close()

        asyncio.run(asyncio.wait_for(scenario(), 120))
    finally:
        display.close()
