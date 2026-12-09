"""Tiny X client for integration tests: logs pointer button events with root coordinates.

Usage: ``python clicklog.py :99``. It maps one override-redirect window covering the whole
root, prints ``ready`` once mapped, then one line per event::

    press <button> <root_x> <root_y>
    release <button> <root_x> <root_y>

Only the display named on the command line is used; ``DISPLAY`` is never consulted.
"""

import sys

from Xlib import X, display


def main(display_name: str) -> int:
    disp = display.Display(f"unix{display_name}")
    root = disp.screen().root
    geometry = root.get_geometry()
    window = root.create_window(
        0,
        0,
        geometry.width,
        geometry.height,
        0,
        X.CopyFromParent,
        X.InputOutput,
        X.CopyFromParent,
        override_redirect=True,
        event_mask=X.ButtonPressMask | X.ButtonReleaseMask,
    )
    window.map()
    disp.sync()
    print("ready", flush=True)
    while True:
        event = disp.next_event()
        if event.type == X.ButtonPress:
            kind = "press"
        elif event.type == X.ButtonRelease:
            kind = "release"
        else:
            continue
        print(kind, event.detail, event.root_x, event.root_y, flush=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
