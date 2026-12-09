"""GTK3 test app posing as a sensitive prompt (sensitive-window tests).

Run with the SYSTEM Python and PyGObject from apt (``python3-gi``, ``gir1.2-gtk-3.0``)::

    /usr/bin/python3 -I fake_prompt.py --display :99 --out events.jsonl

It maps one window whose ``WM_CLASS`` is ``("gcr-prompter", "Gcr-prompter")``, like the GNOME
keyring unlock prompt, holding a password entry named "Password", and appends ``{"event":
"ready", "window": <xid>, "pid": <pid>}`` to ``--out``. It does nothing else and runs until it is
terminated.
"""

import argparse
import json
import os
import re
import sys
from typing import Any

_LOCAL_DISPLAY = re.compile(r":(\d+)")
_REAL_DESKTOP_DISPLAYS = frozenset({0, 1})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--display", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    match = _LOCAL_DISPLAY.fullmatch(args.display)
    if match is None or int(match[1]) in _REAL_DESKTOP_DISPLAYS:
        parser.error("--display must be an isolated local display such as :99")
    return args


def main() -> int:
    args = parse_args()
    os.environ["DISPLAY"] = args.display
    os.environ["GDK_BACKEND"] = "x11"

    import gi  # noqa: PLC0415 - must come after the display is set

    gi.require_version("Gtk", "3.0")
    gi.require_version("GdkX11", "3.0")
    from gi.repository import GdkX11, Gtk  # noqa: PLC0415

    window = Gtk.Window(title="Unlock Login Keyring")
    window.set_wmclass("gcr-prompter", "Gcr-prompter")
    window.set_default_size(320, 100)
    window.connect("destroy", Gtk.main_quit)
    entry = Gtk.Entry()
    entry.set_visibility(False)
    entry.get_accessible().set_name("Password")
    window.add(entry)

    def on_map(widget: Any, _event: Any) -> bool:
        xid = int(GdkX11.X11Window.get_xid(widget.get_window()))
        with open(args.out, "a", encoding="utf-8") as out:
            out.write(json.dumps({"event": "ready", "window": xid, "pid": os.getpid()}) + "\n")
        return False

    window.connect("map-event", on_map)
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
