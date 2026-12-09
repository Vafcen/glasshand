import pytest

from glasshand import __version__
from glasshand.__main__ import main


def test_version_string() -> None:
    assert __version__ == "0.0.0"


def test_main_prints_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"glasshand {__version__}\n"
