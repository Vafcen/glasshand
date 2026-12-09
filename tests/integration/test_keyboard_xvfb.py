"""input/keyboard.py against the isolated Xvfb display, with a real key logger as the target.

The chain under test is the production one: ``Keyboard`` -> real ``JournalClient`` ->
``JournalServer`` (in-process, on a socketpair, releasing through its own ``XConnection``) and
XTest into a separate ``keylog_xlib.py`` process. The display comes from the ``x_display``
fixture, which refuses anything but the isolated one; the layout is switched with
``setxkbmap -display <test display>`` and always restored.
"""

import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from Xlib import display as xdisplay

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.guardian.journal import Item, JournalClient, JournalServer
from glasshand.input.keyboard import CHUNK_CHARS, Keyboard
from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

APPS = Path(__file__).resolve().parent.parent / "apps"
SETXKBMAP_TIMEOUT_S = 15
APP_TIMEOUT_S = 10.0
SETTLE_S = 0.3

ASCII = "".join(chr(code) for code in range(0x20, 0x7F))
LATIN1_AND_MORE = "ñÑçÇ¿¡€@ºª·"
# Dead keys on the es layout (dead_circumflex, dead_grave): no single stroke types them.
ES_DEAD = "^`"
KEYSYM_CONTROL_L = 0xFFE3
KEYSYM_SHIFT_L = 0xFFE1
KEYSYM_T = 0x74


def _setxkbmap(display: str, layout: str) -> None:
    subprocess.run(  # noqa: S603 - fixed argv; display is the validated isolated one
        ["setxkbmap", "-display", display, layout],  # noqa: S607 - resolved from PATH in CI
        check=True,
        timeout=SETXKBMAP_TIMEOUT_S,
    )


def _read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.endswith("}"):  # ignore a half-written last line
            events.append(json.loads(line))
    return events


def _wait_for_event(path: Path, name: str) -> dict[str, Any]:
    deadline = time.monotonic() + APP_TIMEOUT_S
    while time.monotonic() < deadline:
        for event in _read_events(path):
            if event["event"] == name:
                return event
        time.sleep(0.02)
    pytest.fail(f"timed out waiting for {name!r} in {path.name}")


def _settled_keys(path: Path) -> list[dict[str, Any]]:
    """Key events once no new one has arrived for ``SETTLE_S`` (the logger runs async)."""
    last = -1
    stable_since = time.monotonic()
    deadline = time.monotonic() + APP_TIMEOUT_S
    while time.monotonic() < deadline:
        count = len(_read_events(path))
        if count != last:
            last = count
            stable_since = time.monotonic()
        elif time.monotonic() - stable_since >= SETTLE_S:
            break
        time.sleep(0.05)
    return [e for e in _read_events(path) if e["event"] in ("press", "release")]


class App:
    """A test client process; terminated by PID, never by name."""

    def __init__(self, script: str, display: str, out: Path, *extra: str) -> None:
        self.out = out
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv: this interpreter + our script
            [
                sys.executable,
                "-I",
                str(APPS / script),
                "--display",
                display,
                "--out",
                str(out),
                *extra,
            ],
            env={},
            stdin=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


@pytest.fixture
def apps(x_display: str, tmp_path: Path) -> Iterator[Callable[..., App]]:
    started: list[App] = []

    def start(script: str, name: str, *extra: str) -> App:
        app = App(script, x_display, tmp_path / f"{name}.jsonl", *extra)
        started.append(app)
        return app

    try:
        yield start
    finally:
        for app in started:
            app.stop()


class Rig:
    """Keyboard wired to a real journal pair and to the isolated display."""

    def __init__(self, display: str, tmp_path: Path) -> None:
        self.typing = XConnection.open(display)
        self.probe = XConnection.open(display)
        self._release_conn = XConnection.open(display)
        self.focus_display = xdisplay.Display(f"unix{display}")
        worker, guardian = socket.socketpair()
        self._worker = worker
        self.errors: list[BaseException] = []
        self.server = JournalServer(guardian, tmp_path / "held-keys.json", self._release)
        self.thread = threading.Thread(target=self._serve, name="journal-server")
        self.thread.start()
        self.keyboard = Keyboard(self.typing, JournalClient(worker))

    def _release(self, held: frozenset[Item]) -> None:
        for item in held:
            if item.kind == "key":
                self._release_conn.fake_key(item.code, press=False)
            else:
                self._release_conn.fake_button(item.code, press=False)

    def _serve(self) -> None:
        try:
            self.server.serve_forever()
        except BaseException as exc:
            self.errors.append(exc)

    def focus_is(self, window_id: int) -> Callable[[], bool]:
        def check() -> bool:
            focus = self.focus_display.get_input_focus().focus
            return int(getattr(focus, "id", -1)) == window_id

        return check

    def close(self) -> None:
        self._worker.close()  # EOF: the guardian releases whatever is still held
        self.thread.join(timeout=5)
        try:
            assert not self.thread.is_alive()
            assert self.errors == []
            assert self.probe.query_keymap() == frozenset()
            assert self.server.held == frozenset()
        finally:
            for conn in (self.typing, self.probe, self._release_conn):
                conn.close()
            self.focus_display.close()


@pytest.fixture
def rig(x_display: str, tmp_path: Path) -> Iterator[Rig]:
    made = Rig(x_display, tmp_path)
    try:
        yield made
    finally:
        made.close()
        _setxkbmap(x_display, "us")


def test_types_ascii_and_latin1_exactly_and_leaves_nothing_down(
    x_display: str, rig: Rig, apps: Callable[..., App]
) -> None:
    _setxkbmap(x_display, "es")
    text = "".join(ch for ch in ASCII if ch not in ES_DEAD) + "\t\n" + LATIN1_AND_MORE
    keymap_before = rig.typing.keyboard_mapping()
    keylog = apps("keylog_xlib.py", "keylog")
    window = int(_wait_for_event(keylog.out, "ready")["window"])

    rig.keyboard.type_text(text, rig.focus_is(window))

    keys = _settled_keys(keylog.out)
    typed = "".join(e["text"] for e in keys if e["event"] == "press")
    assert typed == text
    presses = [e["keycode"] for e in keys if e["event"] == "press"]
    releases = [e["keycode"] for e in keys if e["event"] == "release"]
    assert sorted(presses) == sorted(releases)  # every press was released
    assert rig.probe.query_keymap() == frozenset()
    assert rig.server.held == frozenset()
    assert rig.typing.keyboard_mapping() == keymap_before  # never remapped


def test_chord_is_seen_in_order_and_released_in_reverse(rig: Rig, apps: Callable[..., App]) -> None:
    keylog = apps("keylog_xlib.py", "keylog")
    window = int(_wait_for_event(keylog.out, "ready")["window"])
    assert rig.focus_is(window)()

    rig.keyboard.press_chord("ctrl+shift+t")

    keys = _settled_keys(keylog.out)
    pressed = [e for e in keys if e["event"] == "press"]
    released = [e for e in keys if e["event"] == "release"]
    assert [e["base_keysym"] for e in pressed] == [KEYSYM_CONTROL_L, KEYSYM_SHIFT_L, KEYSYM_T]
    assert [e["keycode"] for e in released] == [e["keycode"] for e in reversed(pressed)]
    assert rig.probe.query_keymap() == frozenset()
    assert rig.server.held == frozenset()


def test_unmappable_text_presses_nothing(rig: Rig, apps: Callable[..., App]) -> None:
    keylog = apps("keylog_xlib.py", "keylog")
    window = int(_wait_for_event(keylog.out, "ready")["window"])

    with pytest.raises(GlasshandError) as info:
        rig.keyboard.type_text("abc😀", rig.focus_is(window))

    assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
    assert _settled_keys(keylog.out) == []
    assert rig.probe.query_keymap() == frozenset()


def test_focus_thief_aborts_typing_with_focus_changed(rig: Rig, apps: Callable[..., App]) -> None:
    keylog = apps("keylog_xlib.py", "keylog")
    window = int(_wait_for_event(keylog.out, "ready")["window"])
    thief = apps("focus_thief.py", "thief", "--delay-ms", "300")
    _wait_for_event(thief.out, "armed")
    chunks = 20  # 20 chunks paced at 50 ms take at least 1 s; the thief strikes after 300 ms
    on_target = rig.focus_is(window)
    checked: list[bool] = []

    def focus_check() -> bool:
        checked.append(on_target())
        return checked[-1]

    with pytest.raises(GlasshandError) as info:
        rig.keyboard.type_text(
            "a" * (CHUNK_CHARS * chunks),
            focus_check,
            before_chunk=lambda _count: time.sleep(0.05),
        )

    assert info.value.code is ErrorCode.FOCUS_CHANGED
    _wait_for_event(thief.out, "stolen")
    typed = "".join(e["text"] for e in _settled_keys(keylog.out) if e["event"] == "press")
    assert set(typed) <= {"a"}
    # Focus is re-checked before every character: typing stops at the first failed check, and
    # at most the one character racing with the focus switch can land elsewhere.
    sent = checked.count(True)
    assert checked[-1] is False
    assert 0 <= sent - len(typed) <= 1
    assert len(typed) < CHUNK_CHARS * chunks
    assert rig.probe.query_keymap() == frozenset()
    assert rig.server.held == frozenset()
