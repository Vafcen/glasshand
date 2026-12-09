"""``act`` with ``return: "changes"`` from the tree, on the GTK3 test app (P3-07).

Runs only in the integration CI job (isolated Xvfb display, session bus and AT-SPI bus).
"""

import asyncio
import re
from collections.abc import Callable
from pathlib import Path

import pytest
from tests.budget import approx_tokens
from tests.integration.gtk_apps import GtkApp
from tests.integration.test_a11y_view_session import Bridge, conn, find, window_of  # noqa: F401 - reuse the conn fixture

from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

CHANGES_TOKEN_LIMIT = 120


def test_opening_the_dialog_returns_its_elements(
    gtk_app_factory: Callable[..., GtkApp],
    conn: XConnection,  # noqa: F811 - the imported fixture
    tmp_path: Path,
) -> None:
    app = gtk_app_factory("keylog_gtk3.py")
    bridge = Bridge(conn, window_of(conn, app), tmp_path)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            text = await bridge.view_until('"Save As..."')
            open_id, _ = find(text, "btn", "Save As...")
            result = await bridge.tool("act", {"steps": [{"click": open_id}], "settle_ms": 1000})
            assert result.startswith("ok 1/1"), result
            assert approx_tokens(result) <= CHANGES_TOKEN_LIMIT, result
            assert re.search(r'^\+ e[0-9]+ dlg "Save As"', result, re.MULTILINE), result
            cancel_id, _ = find(result.replace("+ ", " "), "btn", "Cancel")
            # The ids from the changes work in the next act.
            after = await bridge.tool("act", {"steps": [{"click": cancel_id}], "return": "none"})
            assert after.startswith("ok 1/1"), after
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 120))
