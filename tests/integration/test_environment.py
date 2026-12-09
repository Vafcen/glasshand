import socket

import pytest
from Xlib import display as xdisplay
from Xlib.ext import randr

pytestmark = pytest.mark.integration

# (name, primary, x, y, width, height) as set up by scripts/ci-integration.sh.
EXPECTED_MONITORS = {
    "DP-0": (True, 0, 0, 2560, 1440),
    "DP-3": (False, 315, 1440, 1920, 1080),
}


def test_x_screen_and_monitors(x_display: str) -> None:
    disp = xdisplay.Display(x_display)
    try:
        screen = disp.screen()
        assert (screen.width_in_pixels, screen.height_in_pixels) == (2560, 2520)

        reply = disp.screen().root.xrandr_get_monitors()
        found = {
            disp.get_atom_name(m.name): (
                bool(m.primary),
                m.x,
                m.y,
                m.width_in_pixels,
                m.height_in_pixels,
            )
            for m in reply.monitors
        }
        assert found == EXPECTED_MONITORS
    finally:
        disp.close()


def test_randr_extension_available(x_display: str) -> None:
    disp = xdisplay.Display(x_display)
    try:
        assert disp.has_extension("RANDR")
        assert randr.query_version(disp.screen().root).major_version >= 1
    finally:
        disp.close()


def test_no_network() -> None:
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 53), timeout=2)
