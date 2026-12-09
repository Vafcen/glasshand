"""O1: static guard. The source tree never touches accessibility settings or Orca.

Runs everywhere (unit job and integration job): it needs no X server and no D-Bus. The
dynamic guards O2-O4 are session fixtures in ``tests/conftest.py``.
"""

from pathlib import Path

import pytest

from tests.a11y_guard import scan_source_tree

SRC = Path(__file__).resolve().parents[2] / "src"


@pytest.mark.regression
def test_o1_source_has_no_a11y_toggle_strings() -> None:
    assert SRC.is_dir()
    assert scan_source_tree(SRC) == []
