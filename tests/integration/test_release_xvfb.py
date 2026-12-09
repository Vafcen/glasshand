"""K5: keys left down by a dead guardian and worker are released from the tmpfs mirror."""

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from glasshand.guardian.cleanup import release_everything
from glasshand.guardian.journal import Item, read_mirror, write_mirror
from glasshand.x11.connection import XConnection

pytestmark = pytest.mark.integration

CHILD_TIMEOUT_S = 30


@pytest.fixture
def conn(x_display: str) -> Iterator[XConnection]:
    connection = XConnection.open(x_display)
    try:
        yield connection
    finally:
        connection.close()


def _letter_keycode(conn: XConnection) -> int:
    """A keycode with a keysym that is not a modifier, so only the mirror can release it."""
    mapping = conn.keyboard_mapping()
    for offset, column in enumerate(mapping.keysyms):
        if column and 0x61 <= column[0] <= 0x7A:  # a..z
            return mapping.min_keycode + offset
    pytest.skip("no letter key in the keymap")


def _hold(conn: XConnection, mirror: Path) -> int:
    """Press a key and button 4 directly (as a killed worker would leave them) and mirror them."""
    keycode = _letter_keycode(conn)
    conn.fake_key(keycode, True)
    conn.fake_button(4, True)
    write_mirror(mirror, frozenset({Item("key", keycode), Item("button", 4)}))
    assert keycode in conn.query_keymap()
    assert 4 in conn.query_pointer().buttons_down
    return keycode


def _assert_nothing_down(conn: XConnection) -> None:
    assert conn.query_keymap() == frozenset()
    assert conn.query_pointer().buttons_down == frozenset()


def test_release_everything_releases_mirrored_input(conn: XConnection, tmp_path: Path) -> None:
    mirror = tmp_path / "glasshand" / "held-keys.json"
    _hold(conn, mirror)
    report = release_everything(conn, mirror)
    assert report.failures == 0
    _assert_nothing_down(conn)
    assert read_mirror(mirror).keys == frozenset()


def test_release_everything_with_corrupt_mirror(conn: XConnection, tmp_path: Path) -> None:
    mirror = tmp_path / "glasshand" / "held-keys.json"
    mirror.parent.mkdir()
    mirror.write_text("garbage")
    modifier = conn.keyboard_mapping()
    shift = next(
        modifier.min_keycode + i for i, col in enumerate(modifier.keysyms) if 0xFFE1 in col
    )
    conn.fake_key(shift, True)
    conn.fake_button(1, True)
    release_everything(conn, mirror)
    _assert_nothing_down(conn)


def test_cli_release_in_child_process(conn: XConnection, x_display: str, tmp_path: Path) -> None:
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700)
    mirror = runtime / "glasshand" / "held-keys.json"
    _hold(conn, mirror)
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "GLASSHAND_TEST_DISPLAY")}
    env["XDG_RUNTIME_DIR"] = str(runtime)
    result = subprocess.run(  # noqa: S603 - fixed argv, test display only
        [sys.executable, "-m", "glasshand", "release", "--display", x_display],
        env=env,
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_S,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "released" in result.stdout
    _assert_nothing_down(conn)
    assert read_mirror(mirror).keys == frozenset()
