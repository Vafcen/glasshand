"""GTK3 test app: a form with every widget kind the phase 3 tests need, logging its input.

Run with the SYSTEM Python and PyGObject from apt (``python3-gi``, ``gir1.2-gtk-3.0``), outside
the project venv::

    /usr/bin/python3 -I keylog_gtk3.py --display :99 --out events.jsonl

It appends one JSON object per line to ``--out``:

* ``{"event": "ready", "window": <xid>, "pid": <pid>}`` once the main window is mapped;
* ``{"event": "press" | "release", "keycode": n, "keysym": k, "name": "a", "text": "a"}`` for
  every key event any of its windows receives;
* ``{"event": "button_press" | "button_release", "button": n, "x_root": x, "y_root": y}`` for
  every pointer button event.

The window holds a text entry named "Name", a password entry named "Password", a multi-line text
view, buttons "Open" and "Save" (Save is disabled until Name is non-empty), a check box, a list
of 150 items and a button that opens the "Save As" dialog (an entry plus "Cancel" and "Save"
buttons). Accessible names are set explicitly. The app only listens; it never sends events and
never touches any setting. It runs until it is terminated.
"""

import argparse
import json
import os
import re
import sys
from typing import Any, TextIO

LIST_ITEMS = 150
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
    # Set before GTK is imported; DISPLAY is the only way GTK picks its display.
    os.environ["DISPLAY"] = args.display
    os.environ["GDK_BACKEND"] = "x11"

    import gi  # noqa: PLC0415 - must come after the display is set

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("GdkX11", "3.0")
    from gi.repository import Gdk, GdkX11, Gtk  # noqa: PLC0415

    out: TextIO = open(args.out, "a", encoding="utf-8")  # noqa: SIM115 - lives as long as the app

    def emit(record: dict[str, Any]) -> None:
        out.write(json.dumps(record) + "\n")
        out.flush()

    def on_event(event: Any, _data: Any) -> None:
        kind = event.type
        if kind in (Gdk.EventType.KEY_PRESS, Gdk.EventType.KEY_RELEASE):
            keyval = int(event.keyval)
            codepoint = Gdk.keyval_to_unicode(keyval)
            pressed = kind == Gdk.EventType.KEY_PRESS
            emit(
                {
                    "event": "press" if pressed else "release",
                    "keycode": int(event.hardware_keycode),
                    "keysym": keyval,
                    "name": Gdk.keyval_name(keyval) or "",
                    "text": chr(codepoint) if pressed and codepoint else "",
                }
            )
        elif kind in (Gdk.EventType.BUTTON_PRESS, Gdk.EventType.BUTTON_RELEASE):
            emit(
                {
                    "event": "button_press"
                    if kind == Gdk.EventType.BUTTON_PRESS
                    else "button_release",
                    "button": int(event.get_button()[1]),
                    "x_root": float(event.get_root_coords()[1]),
                    "y_root": float(event.get_root_coords()[2]),
                }
            )
        Gtk.main_do_event(event)

    def named(widget: Any, name: str) -> Any:
        widget.get_accessible().set_name(name)
        return widget

    window = Gtk.Window(title="Glasshand GTK3 test app")
    window.set_name("keylog-gtk3")
    window.set_wmclass("glasshand-keylog-gtk3", "Glasshand-keylog-gtk3")
    window.set_default_size(420, 600)
    window.connect("destroy", Gtk.main_quit)

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=8)
    window.add(box)

    name_entry = named(Gtk.Entry(), "Name")
    name_entry.set_placeholder_text("Name")
    box.pack_start(name_entry, False, False, 0)

    password_entry = named(Gtk.Entry(), "Password")
    password_entry.set_visibility(False)
    password_entry.set_placeholder_text("Password")
    box.pack_start(password_entry, False, False, 0)

    text_view = named(Gtk.TextView(), "Notes")
    text_view.set_size_request(-1, 80)
    box.pack_start(text_view, False, False, 0)

    buttons = Gtk.Box(spacing=6)
    open_button = named(Gtk.Button(label="Open"), "Open")
    save_button = named(Gtk.Button(label="Save"), "Save")
    save_button.set_sensitive(False)
    name_entry.connect(
        "changed", lambda entry: save_button.set_sensitive(bool(entry.get_text().strip()))
    )
    buttons.pack_start(open_button, False, False, 0)
    buttons.pack_start(save_button, False, False, 0)
    box.pack_start(buttons, False, False, 0)

    box.pack_start(named(Gtk.CheckButton(label="Remember me"), "Remember me"), False, False, 0)

    list_box = named(Gtk.ListBox(), "Items")
    for index in range(1, LIST_ITEMS + 1):
        list_box.add(Gtk.Label(label=f"Item {index}", xalign=0))
    scrolled = Gtk.ScrolledWindow()
    scrolled.set_vexpand(True)
    scrolled.add(list_box)
    box.pack_start(scrolled, True, True, 0)

    def open_dialog(_button: Any) -> None:
        dialog = Gtk.Dialog(title="Save As", transient_for=window, modal=True)
        dialog.set_name("save-as-dialog")
        # Like a real application, whose windows all share one class.
        dialog.set_wmclass("glasshand-keylog-gtk3", "Glasshand-keylog-gtk3")
        dialog.get_accessible().set_name("Save As")
        file_entry = named(Gtk.Entry(), "File name")
        file_entry.set_placeholder_text("File name")
        area = dialog.get_content_area()
        area.set_border_width(8)
        area.add(file_entry)
        named(dialog.add_button("Cancel", Gtk.ResponseType.CANCEL), "Cancel")
        named(dialog.add_button("Save", Gtk.ResponseType.OK), "Save")
        dialog.connect("response", lambda widget, _response: widget.destroy())
        dialog.show_all()

    save_as = named(Gtk.Button(label="Save As..."), "Save As...")
    save_as.connect("clicked", open_dialog)
    box.pack_start(save_as, False, False, 0)

    def on_map(widget: Any, _event: Any) -> bool:
        emit(
            {
                "event": "ready",
                "window": int(GdkX11.X11Window.get_xid(widget.get_window())),
                "pid": os.getpid(),
            }
        )
        return False

    window.connect("map-event", on_map)
    Gdk.Event.handler_set(on_event, None)
    window.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
