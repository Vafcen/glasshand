import os

import pytest
from tests.display_guard import UnsafeDisplayError, resolve_test_display


@pytest.fixture(autouse=True)
def x_display() -> str:
    """The isolated test display; skips the test when GLASSHAND_TEST_DISPLAY is unset."""
    try:
        display = resolve_test_display(os.environ)
    except UnsafeDisplayError as exc:
        pytest.fail(str(exc), pytrace=False)
    if display is None:
        pytest.skip("GLASSHAND_TEST_DISPLAY is not set (integration environment not running)")
    return display
