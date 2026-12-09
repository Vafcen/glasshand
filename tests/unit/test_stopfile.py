"""Stop file creation, the cheap check and the latching watcher."""

import os
import stat
from pathlib import Path

import pytest

from glasshand.guardian.stopfile import (
    POLL_INTERVAL_S,
    StopFileError,
    StopWatcher,
    create_stop_file,
    stop_file_path,
    stop_requested,
)


@pytest.fixture
def stop_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    return tmp_path / "glasshand" / "STOP"


def test_path_comes_from_xdg_runtime_dir(stop_path: Path) -> None:
    assert stop_file_path() == stop_path
    assert stop_file_path({"XDG_RUNTIME_DIR": "/run/user/1000"}) == Path(
        "/run/user/1000/glasshand/STOP"
    )


@pytest.mark.parametrize("value", [None, "", "relative/dir"])
def test_unusable_runtime_dir_is_an_error(value: str | None) -> None:
    env = {} if value is None else {"XDG_RUNTIME_DIR": value}
    with pytest.raises(StopFileError, match="XDG_RUNTIME_DIR"):
        stop_file_path(env)


def test_create_makes_private_dir_and_file(stop_path: Path) -> None:
    assert create_stop_file() == stop_path
    assert stat.S_IMODE(stop_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(stop_path.stat().st_mode) == 0o600
    assert stop_requested() is True


def test_create_is_idempotent_and_tightens_directory(stop_path: Path) -> None:
    stop_path.parent.mkdir(mode=0o755)
    stop_path.parent.chmod(0o755)
    create_stop_file()
    create_stop_file()
    assert stat.S_IMODE(stop_path.parent.stat().st_mode) == 0o700


def test_create_refuses_to_follow_a_symlink(stop_path: Path, tmp_path: Path) -> None:
    stop_path.parent.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    stop_path.symlink_to(victim)
    with pytest.raises(OSError):
        create_stop_file()
    assert victim.read_text() == "keep"


def test_create_with_explicit_path(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "STOP"
    assert create_stop_file(target) == target
    assert stop_requested(target)


def test_requested_is_false_without_file(stop_path: Path) -> None:
    assert stop_requested() is False
    stop_path.parent.mkdir(mode=0o700)
    assert stop_requested() is False


def test_requested_counts_any_entry_including_dangling_symlink(stop_path: Path) -> None:
    stop_path.parent.mkdir(mode=0o700)
    stop_path.symlink_to(stop_path.parent / "nowhere")
    assert stop_requested() is True


def test_requested_fails_closed_when_state_is_unreadable(stop_path: Path) -> None:
    stop_path.parent.mkdir(mode=0o700)
    (stop_path.parent.parent / "plain").write_text("x")
    assert stop_requested(stop_path.parent.parent / "plain" / "STOP") is True  # ENOTDIR
    if os.geteuid() != 0:
        stop_path.parent.chmod(0)
        try:
            assert stop_requested() is True  # EACCES
        finally:
            stop_path.parent.chmod(0o700)


def test_watcher_sees_file_and_latches_after_removal(stop_path: Path) -> None:
    watcher = StopWatcher()
    assert watcher.poll() is False
    assert watcher.latched is False
    create_stop_file()
    assert watcher.poll() is True
    stop_path.unlink()
    assert stop_requested() is False
    assert watcher.poll() is True
    assert watcher.latched is True


def test_new_watcher_after_removal_starts_clear(stop_path: Path) -> None:
    create_stop_file()
    assert StopWatcher().poll() is True
    stop_path.unlink()
    assert StopWatcher().poll() is False


def test_watcher_needs_a_usable_runtime_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    with pytest.raises(StopFileError):
        StopWatcher()
    assert StopWatcher(Path("/nonexistent-glasshand/STOP")).poll() is False


def test_interval_is_200_ms() -> None:
    assert POLL_INTERVAL_S == 0.2
