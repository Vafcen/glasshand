"""MCP end to end over stdio: ``python -m glasshand serve`` on the isolated Xvfb display.

The whole production chain runs: guardian (hotkeys, stop file, activity monitor, journal) and
worker (MCP server, gates, XTest), driven by a raw JSON-RPC client. The target is the python-xlib
key logger, allowlisted by WM_CLASS plus the test interpreter and started by ``launch``.
"""

import time
from pathlib import Path

import pytest
from tests.e2e import (
    KEYSYM_CONTROL_L,
    WM_CLASS,
    glasshand_stop,
    launch_keylog,
    presses,
    running_bridge,
    settled_keys,
)
from tests.mcp_stdio import McpProcess

from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

STOP_DEADLINE_S = 2.0
EXIT_TIMEOUT_S = 20.0


def test_mcp_session_end_to_end(x_display: str, tmp_path: Path) -> None:
    with running_bridge(tmp_path, x_display) as bridge:
        server = bridge.server
        tools = [tool["name"] for tool in server.list_tools()]
        assert tools == ["status", "windows", "view", "screenshot", "act", "launch"]

        status = McpProcess.text(server.call_tool("status", {}))
        assert status.startswith("glasshand "), bridge.log()
        assert "stopped: no" in status
        assert "m1* 2560x1440+0+0" in status

        window_id = launch_keylog(bridge)

        windows = McpProcess.text(server.call_tool("windows", {}))
        line = next(e for e in windows.splitlines() if e.split()[0].rstrip("*") == window_id)
        assert WM_CLASS in line.lower()

        shot = server.call_tool("screenshot", {"max_side": 512})
        assert not shot.get("isError"), McpProcess.text(shot)
        kinds = [block["type"] for block in shot["content"]]
        assert kinds == ["image", "text"]
        assert shot["content"][0]["mimeType"] == "image/png"
        assert McpProcess.text(shot).startswith("s1 m1 512x288 ")

        steps = [
            {"focus": window_id},
            {"wait": 300},
            {"type": "hello World 42"},
            {"key": "ctrl+a"},
        ]
        result = server.call_tool("act", {"steps": steps}, timeout_s=30)
        text = McpProcess.text(result)
        assert text.startswith("ok 4/4"), f"{text}\n{bridge.log()}"

        events = settled_keys(bridge.keylog_out)
        typed = "".join(e["text"] for e in events if e["event"] == "press")
        assert typed == "hello World 42a"
        control = [i for i, e in enumerate(events) if e["base_keysym"] == KEYSYM_CONTROL_L]
        a_presses = [i for i, e in enumerate(events) if e["event"] == "press" and e["text"] == "a"]
        assert len(control) == 2, "ctrl went down and up once"
        assert control[0] < a_presses[-1] < control[1], "the chord wrapped 'a' in ctrl"

        # Emergency stop through the stop file: the next action is refused.
        before = len(presses(bridge.keylog_out))
        glasshand_stop(bridge.env)
        refused = McpProcess.text(server.call_tool("act", {"steps": [{"type": "x"}]}))
        assert refused.startswith("error STEP 1/1 STOPPED"), refused
        deadline = time.monotonic() + STOP_DEADLINE_S
        while "stopped: yes" not in McpProcess.text(server.call_tool("status", {})):
            assert time.monotonic() < deadline, "the guardian did not latch the stop"
            time.sleep(0.05)
        assert len(presses(bridge.keylog_out)) == before

        # The client hangs up: the bridge exits and nothing is left held.
        server.close_stdin()
        assert server.wait(EXIT_TIMEOUT_S) == 0, bridge.log()

    with XConnection.open(x_display) as conn:
        assert conn.query_keymap() == frozenset()
        assert conn.query_pointer().buttons_down == frozenset()
    audit = (tmp_path / "state" / "glasshand" / "audit.jsonl").read_text()
    assert "hello" not in audit
    assert '"event":"stop"' in audit
