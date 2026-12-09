"""Stuck-key regression tests (QUALITY.md §4.1) against the whole bridge on the Xvfb display.

K2: SIGTERM to the worker while it types 500 characters; every key is up within 200 ms. The
bridge is the production one (``python -m glasshand serve``), driven over MCP stdio.
"""

import os
import signal
import time
from pathlib import Path

import pytest

from glasshand.guardian.supervisor import EXIT_WORKER_FAILED
from glasshand.x11.connection import XConnection
from tests.e2e import launch_keylog, presses, process_gone, running_bridge, worker_pid

pytestmark = [pytest.mark.regression, pytest.mark.integration]

RELEASE_DEADLINE_S = 0.2
WATCH_AFTER_S = 1.0
"""How long the keymap is sampled after the release: a worker still typing would show up."""
TYPING_STARTED_PRESSES = 40
EXIT_TIMEOUT_S = 10.0
TEXT = "abcdefghij" * 50


def test_k2_sigterm_to_worker_while_typing(x_display: str, tmp_path: Path) -> None:
    with running_bridge(tmp_path, x_display) as bridge, XConnection.open(x_display) as probe:
        server = bridge.server
        window_id = launch_keylog(bridge)
        worker = worker_pid(server.proc.pid)
        steps = [{"focus": window_id}, {"wait": 300}, {"type": TEXT}]
        server.send_request("tools/call", {"name": "act", "arguments": {"steps": steps}})

        deadline = time.monotonic() + 15
        while len(presses(bridge.keylog_out)) < TYPING_STARTED_PRESSES:
            assert time.monotonic() < deadline, f"typing did not start\n{bridge.log()}"
            time.sleep(0.01)
        assert not process_gone(worker)

        os.kill(worker, signal.SIGTERM)
        killed = time.monotonic()
        while probe.query_keymap():
            assert time.monotonic() - killed <= RELEASE_DEADLINE_S, "keys still down"
            time.sleep(0.002)
        released_after = time.monotonic() - killed
        assert released_after <= RELEASE_DEADLINE_S

        # Released for good: the worker is gone and nothing goes down any more.
        watch_end = time.monotonic() + WATCH_AFTER_S
        while time.monotonic() < watch_end:
            assert probe.query_keymap() == frozenset(), "a key went down after the release"
            time.sleep(0.005)
        assert process_gone(worker)
        assert probe.query_pointer().buttons_down == frozenset()

        # The guardian never restarts the worker: it exits (worker failure code) once it is gone.
        assert server.wait(EXIT_TIMEOUT_S) == EXIT_WORKER_FAILED, bridge.log()
        assert len(presses(bridge.keylog_out)) < len(TEXT), "typing was cut short"
