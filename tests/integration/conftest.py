import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from tests.display_guard import UnsafeDisplayError, resolve_test_display
from tests.integration.gtk_apps import GtkApp, start_app, stop_app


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


@pytest.fixture
def gtk_app_factory(x_display: str, tmp_path: Path) -> Iterator[Callable[..., GtkApp]]:
    """``start(script, *extra)`` runs a GTK test app on the test display; all stop at teardown.

    Gated like the other integration fixtures: ``x_display`` skips unless the isolated test
    display is set, and the apps also need the isolated session bus of the CI script.
    """
    if os.environ.get("GLASSHAND_ISOLATED_SESSION") != "1":
        pytest.skip("GTK test apps need the isolated session bus of scripts/ci-integration.sh")
    started: list[GtkApp] = []

    def start(script: str, *extra: str) -> GtkApp:
        out = tmp_path / f"{Path(script).stem}-{len(started)}.jsonl"
        app = start_app(script, x_display, out, os.environ, extra)
        started.append(app)
        return app

    yield start
    for app in reversed(started):
        stop_app(app)
