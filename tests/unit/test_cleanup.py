"""Startup cleanup and the ``release`` CLI with fakes."""

import json
from pathlib import Path

import pytest

from glasshand import __main__ as cli
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.guardian.cleanup import (
    MODIFIER_KEYSYMS,
    modifier_keycodes,
    release_everything,
)
from glasshand.guardian.journal import Item, read_mirror, write_mirror
from glasshand.x11.connection import KeyboardMapping, XConnection, XConnectionError

MIN_KEYCODE = 8
# keycode = 8 + index
MODS = sorted(MODIFIER_KEYSYMS)


def make_mapping() -> KeyboardMapping:
    columns: list[tuple[int, ...]] = [(0x61, 0x41)] * 248  # plain letters
    columns = list(columns)
    for offset, keysym in enumerate(MODS):
        columns[10 + offset] = (0, keysym)  # modifier in a non-first column too
    return KeyboardMapping(MIN_KEYCODE, 255, tuple(columns))


MOD_KEYCODES = frozenset(MIN_KEYCODE + 10 + i for i in range(len(MODS)))


class FakeX:
    def __init__(self, fail_keys: set[int] | None = None, fail_mapping: bool = False) -> None:
        self.released_keys: list[int] = []
        self.released_buttons: list[int] = []
        self.pressed: list[tuple[str, int]] = []
        self.fail_keys = fail_keys or set()
        self.fail_mapping = fail_mapping

    def keyboard_mapping(self) -> KeyboardMapping:
        if self.fail_mapping:
            raise OSError("mapping")
        return make_mapping()

    def fake_key(self, keycode: int, press: bool) -> None:
        if press:
            self.pressed.append(("key", keycode))
        if keycode in self.fail_keys:
            raise OSError("boom")
        self.released_keys.append(keycode)

    def fake_button(self, button: int, press: bool) -> None:
        if press:
            self.pressed.append(("button", button))
        if button == 2 and self.fail_keys:
            raise OSError("boom")
        self.released_buttons.append(button)


@pytest.fixture
def mirror(tmp_path: Path) -> Path:
    return tmp_path / "glasshand" / "held-keys.json"


def test_modifier_keycodes_cover_every_modifier() -> None:
    assert modifier_keycodes(make_mapping()) == MOD_KEYCODES
    assert len(MOD_KEYCODES) == 14


def test_releases_mirror_modifiers_and_buttons_then_clears(mirror: Path) -> None:
    write_mirror(mirror, frozenset({Item("key", 38), Item("button", 5)}))
    x = FakeX()
    report = release_everything(x, mirror)
    assert set(x.released_keys) == MOD_KEYCODES | {38}
    assert set(x.released_buttons) == {1, 2, 3, 5}
    assert x.pressed == []
    assert report.keys_released == len(MOD_KEYCODES) + 1
    assert report.buttons_released == 4
    assert report.failures == 0
    assert not report.mirror_corrupt
    assert report.mirror_cleared
    state = read_mirror(mirror)
    assert not state.keys and not state.buttons and not state.corrupt


def test_corrupt_mirror_still_releases_modifiers(mirror: Path) -> None:
    mirror.parent.mkdir(parents=True)
    mirror.write_text("{not json")
    x = FakeX()
    report = release_everything(x, mirror)
    assert report.mirror_corrupt
    assert set(x.released_keys) == MOD_KEYCODES
    assert set(x.released_buttons) == {1, 2, 3}
    assert not read_mirror(mirror).corrupt  # rewritten clean


def test_missing_mirror_is_not_an_error(mirror: Path) -> None:
    x = FakeX()
    report = release_everything(x, mirror)
    assert not report.mirror_corrupt
    assert set(x.released_keys) == MOD_KEYCODES
    assert report.failures == 0


def test_failing_release_does_not_stop_the_others(mirror: Path) -> None:
    write_mirror(mirror, frozenset({Item("key", 38), Item("key", 40)}))
    failing = min(MOD_KEYCODES)
    x = FakeX(fail_keys={failing, 38})
    report = release_everything(x, mirror)
    assert set(x.released_keys) == (MOD_KEYCODES - {failing}) | {40}
    assert set(x.released_buttons) == {1, 3}  # button 2 failed too
    assert report.failures == 3
    assert not report.mirror_cleared
    assert read_mirror(mirror).keys == {38, 40}  # kept for the next start


def test_mapping_failure_still_releases_mirror_and_buttons(mirror: Path) -> None:
    write_mirror(mirror, frozenset({Item("key", 38)}))
    x = FakeX(fail_mapping=True)
    report = release_everything(x, mirror)
    assert x.released_keys == [38]
    assert set(x.released_buttons) == {1, 2, 3}
    assert report.failures == 1
    assert not report.mirror_cleared


def test_mirror_clear_failure_is_reported(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    path = blocker / "held-keys.json"  # parent is a file: cannot be written
    report = release_everything(FakeX(), path)
    assert report.failures == 1
    assert not report.mirror_cleared


# -- CLI ------------------------------------------------------------------------------


class FakeConn(FakeX):
    closed = False

    def close(self) -> None:
        self.closed = True


def test_cli_release_uses_display_option(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("DISPLAY", raising=False)
    opened: list[str] = []
    conn = FakeConn()

    def fake_open(display: str) -> FakeConn:
        opened.append(display)
        return conn

    monkeypatch.setattr(XConnection, "open", fake_open)
    assert cli.main(["release", "--display", ":77"]) == 0
    assert opened == [":77"]
    assert conn.closed
    assert "released" in capsys.readouterr().out


def test_cli_release_defaults_to_display_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setenv("DISPLAY", ":55")
    opened: list[str] = []
    mirror = tmp_path / "glasshand" / "held-keys.json"
    mirror.parent.mkdir()
    mirror.write_text(json.dumps({"bad": 1}))

    def fake_open(display: str) -> FakeConn:
        opened.append(display)
        return FakeConn()

    monkeypatch.setattr(XConnection, "open", fake_open)
    assert cli.main(["release"]) == 0
    assert opened == [":55"]
    assert "corrupt" in capsys.readouterr().out


def test_cli_release_without_display_is_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DISPLAY", raising=False)
    assert cli.main(["release"]) == cli.EXIT_USAGE
    assert "no display" in capsys.readouterr().err


@pytest.mark.parametrize("display", ["example.com:0", "tcp/host:0", "0", ":x"])
def test_cli_release_rejects_non_local_display(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    display: str,
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert cli.main(["release", "--display", display]) == cli.EXIT_USAGE
    assert "local display" in capsys.readouterr().err


def test_cli_release_without_runtime_dir(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert cli.main(["release", "--display", ":1"]) == cli.EXIT_FAILURE
    assert "XDG_RUNTIME_DIR" in capsys.readouterr().err


def test_cli_release_connection_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))

    def fake_open(display: str) -> FakeConn:
        raise XConnectionError("cannot open")

    monkeypatch.setattr(XConnection, "open", fake_open)
    assert cli.main(["release", "--display", ":1"]) == cli.EXIT_FAILURE
    assert "cannot open" in capsys.readouterr().err


def test_cli_release_reports_failures_in_exit_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(XConnection, "open", lambda display: FakeConn(fail_mapping=True))
    assert cli.main(["release", "--display", ":1"]) == cli.EXIT_FAILURE


def test_cli_release_survives_glasshand_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    conn = FakeConn()
    monkeypatch.setattr(XConnection, "open", lambda display: conn)

    def boom(*_: object) -> None:
        raise GlasshandError(ErrorCode.TIMEOUT, "slow")

    monkeypatch.setattr(cli, "release_everything", boom)
    assert cli.main(["release", "--display", ":1"]) == cli.EXIT_FAILURE
    assert conn.closed


def test_cli_without_command_is_usage_error() -> None:
    assert cli.main([]) == cli.EXIT_USAGE
