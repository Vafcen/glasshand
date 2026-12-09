"""GTK3 test app that blocks its main loop on demand (AT-SPI timeout tests).

Run with the SYSTEM Python and PyGObject from apt (``python3-gi``, ``gir1.2-gtk-3.0``)::

    /usr/bin/python3 -I slow_app.py --display :99 --out events.jsonl --block-ms 4000

It maps one window with an entry named "Name" and appends ``{"event": "ready", "window": <xid>,
"pid": <pid>}`` to ``--out``. Every ``SIGUSR1`` it receives blocks the GTK main loop for
``--block-ms`` milliseconds (``{"event": "blocked", "ms": N}`` before, ``{"event": "unblocked"}``
after), so AT-SPI calls to the app time out meanwhile. It runs until it is terminated.
"""

import argparse
import json
import os
import re
import signal
import sys
import time
from typing import Any, TextIO

_LOCAL_DISPLAY = re.compile(r":(\d+)")
_REAL_DESKTOP_DISPLAYS = frozenset({0, 1})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--display", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--block-ms", type=int, required=True)
    args = parser.parse_args()
    match = _LOCAL_DISPLAY.fullmatch(args.display)
    if match is None or int(match[1]) in _REAL_DESKTOP_DISPLAYS:
        parser.error("--display must be an isolated local display such as :99")
    if args.block_ms <= 0:
        parser.error("--block-ms must be positive")
    return args


def main() -> int:
    args = parse_args()
    os.environ["DISPLAY"] = args.display
    os.environ["GDK_BACKEND"] = "x11"

    import gi  # noqa: PLC0415 - must come after the display is set

    gi.require_version("Gtk", "3.0")
    gi.require_version("GdkX11", "3.0")
    from gi.repository import GdkX11, GLib, Gtk  # noqa: PLC0415

    out: TextIO = open(args.out, "a", encoding="utf-8")  # noqa: SIM115 - lives as long as the app

    def emit(record: dict[str, Any]) -> None:
        out.write(json.dumps(record) + "\n")
        out.flush()

    window = Gtk.Window(title="Glasshand slow app")
    window.set_wmclass("glasshand-slow-app", "Glasshand-slow-app")
    window.set_default_size(300, 100)
    window.connect("destroy", Gtk.main_quit)
    entry = Gtk.Entry()
    entry.get_accessible().set_name("Name")
    window.add(entry)

    def block() -> bool:
        # Runs inside the GTK main loop, so sleeping here stalls every AT-SPI request.
        emit({"event": "blocked", "ms": args.block_ms})
        time.sleep(args.block_ms / 1000)
        emit({"event": "unblocked"})
        return True  # keep the handler installed

    GLib.unix_signal_add(GLib.PRIORITY_HIGH, signal.SIGUSR1, block)

    def on_map(widget: Any, _event: Any) -> bool:
        xid = int(GdkX11.X11Window.get_xid(widget.get_window()))
        emit({"event": "ready", "window": xid, "pid": os.getpid()})
        return False

    window.connect("map-event", on_map)
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
