"""Phase-3 exit criteria (docs/PHASES.md), measured in the integration CI job.

* Token budget: "open the dialog, fill the name, press Save" on the GTK3 test app, through the
  real bridge over MCP stdio, with only ``view`` and ``act`` and no screenshot. All
  agent-visible text must stay within 1,500 tokens (``tests.budget``).
* Latency: p95 of a full ``view`` of the GTK4 test app (about 300 nodes) <= 500 ms, in the
  best of up to three rounds.
"""

import asyncio
import json
import os
import re
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from tests.budget import approx_tokens, percentile, session_tokens, visible_text
from tests.e2e import bridge_env
from tests.integration.gtk_apps import SYSTEM_PYTHON, GtkApp, app_argv, stop_pid
from tests.integration.test_a11y_view_session import Bridge, window_of
from tests.integration.test_launch_a11y_session import ready_pid
from tests.mcp_stdio import McpProcess

from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent.parent
TOKEN_BUDGET = 1500
VIEWS = 30
VIEW_PACE_S = 0.4  # clear of the view rate limit
P95_BUDGET_MS = 500.0
ROUNDS = 3  # a CI runner can stall for seconds; the best round counts
APP_NAME = "form"
WM_CLASS = "glasshand-keylog-gtk3"
READY_TIMEOUT_S = 15.0


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def write_config(config_home: Path, display: str, out: Path) -> None:
    """A 0600 config allowlisting only the GTK3 test app."""
    directory = config_home / "glasshand"
    directory.mkdir(mode=0o700, parents=True)
    text = (
        f"[apps.{APP_NAME}]\n"
        f"wm_class = {json.dumps(WM_CLASS)}\n"
        f"exe = {json.dumps(str(Path(SYSTEM_PYTHON).resolve()))}\n"
        f"launch = {json.dumps(app_argv('keylog_gtk3.py', display, out))}\n"
    )
    fd = os.open(directory / "config.toml", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def element(text: str, role: str, name: str) -> str:
    """The id of the first element with this role and name in a view or change lines."""
    match = re.search(rf'(e[0-9]+) {role}\*? "{re.escape(name)}"', text)
    assert match, f"no {role} {name!r} in:\n{text}"
    return match[1]


def test_the_dialog_task_fits_the_token_budget_without_a_screenshot(
    x_display: str,
    tmp_path: Path,
    gtk_app_factory: Callable[..., GtkApp],
    capsys: pytest.CaptureFixture[str],
) -> None:
    del gtk_app_factory  # only its skip gate: the isolated session of ci-integration.sh
    out = tmp_path / "app.jsonl"
    env = bridge_env(tmp_path, x_display)
    write_config(Path(env["XDG_CONFIG_HOME"]), x_display, out)
    stderr = tmp_path / "bridge.stderr"
    server = McpProcess([sys.executable, "-m", "glasshand", "serve"], env, stderr, cwd=ROOT)
    results: list[dict[str, Any]] = []

    def use(tool: str, args: dict[str, Any]) -> str:
        result = server.call_tool(tool, args, timeout_s=40)
        results.append(result)
        assert all(block["type"] == "text" for block in result["content"]), "no images"
        text = visible_text(result)
        assert not result.get("isError"), f"{text}\n{stderr.read_text(errors='replace')}"
        return text

    pid: int | None = None
    try:
        server.initialize(timeout_s=30)
        # Set-up, not part of the task: start the app and let it register on the AT-SPI bus.
        server.call_tool("launch", {"app": APP_NAME}, timeout_s=30)
        pid = ready_pid(out)
        deadline = time.monotonic() + READY_TIMEOUT_S
        while "Save As..." not in visible_text(server.call_tool("view", {})):
            assert time.monotonic() < deadline, "the app never registered"
            time.sleep(0.5)
        time.sleep(1.0)

        # The task: open the dialog, fill the name, press Save.
        form = use("view", {})
        opened = use("act", {"steps": [{"click": element(form, "btn", "Save As...")}]})
        name, save = element(opened, "txt", "File name"), element(opened, "btn", "Save")
        filled = use("act", {"steps": [{"type": "report.txt", "into": name}]})
        assert '="report.txt' in filled, filled
        saved = use("act", {"steps": [{"click": save}]})
        assert re.search(r"closed w[0-9]+", saved), saved
    finally:
        server.kill()
        if pid is not None:
            stop_pid(pid)

    per_call = [approx_tokens(visible_text(r)) for r in results]
    total = session_tokens(results)
    with capsys.disabled():  # show the measurement in the CI log even when the test passes
        print(f"\nphase-3 token benchmark: {total} tokens (view/act/act/act: {per_call})")
    assert total <= TOKEN_BUDGET, f"{total} tokens > {TOKEN_BUDGET}: {per_call}"


def test_view_latency_p95(
    gtk_app_factory: Callable[..., GtkApp],
    conn: XConnection,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = gtk_app_factory("keylog_gtk4.py")
    bridge = Bridge(conn, window_of(conn, app), tmp_path)
    percentiles: list[tuple[float, float]] = []

    async def one_round() -> tuple[float, float]:
        durations_ms: list[float] = []
        for _ in range(VIEWS):
            await asyncio.sleep(VIEW_PACE_S)  # pacing is outside the timed section
            started = time.perf_counter()
            text = await bridge.tool("view", {"window": bridge.window.id})
            durations_ms.append((time.perf_counter() - started) * 1000)
            assert '"Save As..."' in text, text
        return percentile(durations_ms, 0.5), percentile(durations_ms, 0.95)

    async def scenario() -> None:
        await bridge.bus.connect()
        try:
            await bridge.view_until('"Save As..."')
            for _ in range(ROUNDS):
                percentiles.append(await one_round())
                if percentiles[-1][1] <= P95_BUDGET_MS:
                    break
        finally:
            await bridge.bus.close()

    asyncio.run(asyncio.wait_for(scenario(), 240))
    p50, p95 = percentiles[-1]
    with capsys.disabled():
        print(f"\nphase-3 view latency over {VIEWS} calls: p50 {p50:.1f} ms, p95 {p95:.1f} ms")
    assert p95 <= P95_BUDGET_MS, f"p95 {p95:.1f} ms > {P95_BUDGET_MS} ms (p50 {p50:.1f} ms)"
