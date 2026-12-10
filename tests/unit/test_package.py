import re
from pathlib import Path

import pytest

from glasshand import __main__ as cli
from glasshand import __version__
from glasshand.__main__ import main


def test_version_string() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_main_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"glasshand {__version__}\n"


def test_serve_command_runs_the_guardian(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "serve", lambda: 7)
    assert main(["serve"]) == 7


def test_worker_command_passes_its_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[int, str, list[str]]] = []

    def fake_run(fd: int, display: str, notices: list[str]) -> int:
        calls.append((fd, display, notices))
        return 2

    monkeypatch.setattr(cli, "run_worker", fake_run)
    assert main(["worker", "--journal-fd", "5", "--display", ":3", "--notice", "a"]) == 2
    assert calls == [(5, ":3", ["a"])]


def test_worker_command_requires_the_journal_fd(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["worker", "--display", ":3"])
    assert exc.value.code == 2
    assert "--journal-fd" in capsys.readouterr().err


def test_worker_is_not_advertised(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "serve" in out
    assert "stop" in out
    assert "worker" not in out


def test_stop_command_creates_the_stop_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert main(["stop"]) == 0
    assert (tmp_path / "glasshand" / "STOP").exists()
    assert "stop requested" in capsys.readouterr().out
    assert main(["stop"]) == 0  # idempotent


def test_stop_command_without_runtime_dir(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    assert main(["stop"]) == cli.EXIT_FAILURE
    assert "cannot create the stop file" in capsys.readouterr().err
