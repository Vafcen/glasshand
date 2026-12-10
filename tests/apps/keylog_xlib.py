"""Tiny X11 key logger used as the typing target of the Xvfb integration tests.

Run with the project's Python (python-xlib only, no GTK)::

    python -I keylog_xlib.py --display :99 --out events.jsonl

It maps one window, gives it the input focus and appends one JSON object per line to ``--out``:

* ``{"event": "ready", "window": <id>, "pid": <pid>}`` once the window is mapped and focused;
* ``{"event": "press" | "release", "keycode": n, "base_keysym": k, "keysym": k, "text": "c"}``
  for every key event. ``keysym`` is decoded from the keyboard mapping and the modifier state
  (Shift = level 2, ISO_Level3_Shift = level 3, both = level 4); ``text`` is the character it
  produces on a press, and empty for modifiers and keys without a character.

The window's ``WM_CLASS`` is ``("glasshand-keylog", "Glasshand-keylog")`` so the MCP end-to-end
test can allowlist it by class plus the interpreter's executable. It only listens. It never sends
events and never changes the keyboard mapping. The process runs until it is terminated.
"""

import argparse
import json
import os
import sys
from typing import Any, TextIO

from Xlib import X, Xutil
from Xlib import display as xdisplay

KEYSYM_ISO_LEVEL3_SHIFT = 0xFE03
KEYSYM_RETURN = 0xFF0D
KEYSYM_TAB = 0xFF09
_UNICODE_KEYSYM_BASE = 0x01000000
_SHIFT_COLUMN = 1
_LEVEL3_COLUMN = 4
_MAX_COLUMN = 5


def keysym_text(keysym: int) -> str:
    """The character a keysym produces, or an empty string."""
    if keysym == KEYSYM_RETURN:
        return "\n"
    if keysym == KEYSYM_TAB:
        return "\t"
    if 0x20 <= keysym <= 0x7E or 0xA0 <= keysym <= 0xFF or 0x20A0 <= keysym <= 0x20AC:
        return chr(keysym)
    if keysym >= _UNICODE_KEYSYM_BASE:
        return chr(keysym - _UNICODE_KEYSYM_BASE)
    return ""


def level3_mask(display: Any) -> int:
    """Modifier mask of the modifier that ISO_Level3_Shift is bound to (0 if none)."""
    mask = 0
    for index, keycodes in enumerate(display.get_modifier_mapping()):
        for keycode in keycodes:
            if keycode and any(
                display.keycode_to_keysym(keycode, column) == KEYSYM_ISO_LEVEL3_SHIFT
                for column in range(_MAX_COLUMN + 1)
            ):
                mask |= 1 << index
    return mask


def emit(out: TextIO, record: dict[str, Any]) -> None:
    out.write(json.dumps(record) + "\n")
    out.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--display", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--pinned", action="store_true", help="ask the WM to keep 10,10")
    args = parser.parse_args()

    display = xdisplay.Display(f"unix{args.display}")
    screen = display.screen()
    window = screen.root.create_window(
        10,
        10,
        300,
        100,
        0,
        screen.root_depth,
        X.InputOutput,
        X.CopyFromParent,
        background_pixel=screen.white_pixel,
        event_mask=X.KeyPressMask | X.KeyReleaseMask | X.StructureNotifyMask,
    )
    window.set_wm_name("glasshand keylog")
    window.set_wm_class("glasshand-keylog", "Glasshand-keylog")
    if args.pinned:  # otherwise the window manager places the window where there is room
        window.set_wm_normal_hints(flags=Xutil.USPosition)
    window.map()
    display.sync()
    while display.next_event().type != X.MapNotify:
        pass
    display.set_input_focus(window, X.RevertToParent, X.CurrentTime)
    display.sync()

    l3 = level3_mask(display)
    with open(args.out, "a", encoding="utf-8") as out:
        emit(out, {"event": "ready", "window": int(window.id), "pid": os.getpid()})
        while True:
            event = display.next_event()
            if event.type not in (X.KeyPress, X.KeyRelease):
                continue
            keycode = int(event.detail)
            state = int(event.state)
            column = (_SHIFT_COLUMN if state & X.ShiftMask else 0) + (
                _LEVEL3_COLUMN if state & l3 else 0
            )
            keysym = int(display.keycode_to_keysym(keycode, column))
            pressed = event.type == X.KeyPress
            emit(
                out,
                {
                    "event": "press" if pressed else "release",
                    "keycode": keycode,
                    "base_keysym": int(display.keycode_to_keysym(keycode, 0)),
                    "keysym": keysym,
                    "text": keysym_text(keysym) if pressed else "",
                },
            )


if __name__ == "__main__":
    sys.exit(main())
