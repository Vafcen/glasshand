"""GTK4 test app: the same form as ``keylog_gtk3.py``, logging its input.

Run with the SYSTEM Python and PyGObject from apt (``python3-gi``, ``gir1.2-gtk-4.0``), outside
the project venv::

    /usr/bin/python3 -I keylog_gtk4.py --display :99 --out events.jsonl

It appends one JSON object per line to ``--out``, with the same records as ``keylog_gtk3.py``:
``ready`` (window XID and PID), ``press``/``release`` for keys and ``button_press``/
``button_release`` for pointer buttons, from every window of the app (the "Save As" dialog
included). The window holds a text entry named "Name", a password entry named "Password", a
multi-line text view, buttons "Open" and "Save" (Save is disabled until Name is non-empty), a
check box, a list of 150 items and a button that opens the "Save As" dialog. Accessible labels are
set explicitly. The app only listens; it never sends events and never touches any setting. It
runs until it is terminated.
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

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    gi.require_version("GdkX11", "4.0")
    from gi.repository import Gdk, GdkX11, Gio, Gtk  # noqa: PLC0415

    out: TextIO = open(args.out, "a", encoding="utf-8")  # noqa: SIM115 - lives as long as the app

    def emit(record: dict[str, Any]) -> None:
        out.write(json.dumps(record) + "\n")
        out.flush()

    def key_record(name: str) -> Any:
        def handler(_controller: Any, keyval: int, keycode: int, _state: Any, *_extra: Any) -> bool:
            codepoint = Gdk.keyval_to_unicode(keyval)
            emit(
                {
                    "event": name,
                    "keycode": int(keycode),
                    "keysym": int(keyval),
                    "name": Gdk.keyval_name(keyval) or "",
                    "text": chr(codepoint) if name == "press" and codepoint else "",
                }
            )
            return False

        return handler

    def click_record(name: str) -> Any:
        def handler(gesture: Any, *_args: Any) -> None:
            button = int(gesture.get_current_button())
            emit({"event": name, "button": button})

        return handler

    def log_input(window: Any) -> None:
        # Capture phase: the controllers see events before any child widget consumes them.
        keys = Gtk.EventControllerKey()
        keys.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        keys.connect("key-pressed", key_record("press"))
        keys.connect("key-released", key_record("release"))
        window.add_controller(keys)
        clicks = Gtk.GestureClick()
        clicks.set_button(0)  # every button
        clicks.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        clicks.connect("pressed", click_record("button_press"))
        clicks.connect("released", click_record("button_release"))
        window.add_controller(clicks)

    def named(widget: Any, name: str) -> Any:
        widget.update_property([Gtk.AccessibleProperty.LABEL], [name])
        return widget

    def build(app: Any) -> None:
        window = Gtk.ApplicationWindow(application=app, title="Glasshand GTK4 test app")
        window.set_default_size(420, 600)
        log_input(window)

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(8)
        window.set_child(box)

        name_entry = named(Gtk.Entry(), "Name")
        name_entry.set_placeholder_text("Name")
        box.append(name_entry)

        password_entry = named(Gtk.PasswordEntry(), "Password")
        box.append(password_entry)

        text_view = named(Gtk.TextView(), "Notes")
        text_view.set_size_request(-1, 80)
        box.append(text_view)

        buttons = Gtk.Box(spacing=6)
        open_button = named(Gtk.Button(label="Open"), "Open")
        save_button = named(Gtk.Button(label="Save"), "Save")
        save_button.set_sensitive(False)
        name_entry.connect(
            "changed", lambda entry: save_button.set_sensitive(bool(entry.get_text().strip()))
        )
        buttons.append(open_button)
        buttons.append(save_button)
        box.append(buttons)

        box.append(named(Gtk.CheckButton(label="Remember me"), "Remember me"))

        list_box = named(Gtk.ListBox(), "Items")
        for index in range(1, LIST_ITEMS + 1):
            label = Gtk.Label(label=f"Item {index}", xalign=0)
            list_box.append(label)
        scrolled = Gtk.ScrolledWindow()
        scrolled.set_vexpand(True)
        scrolled.set_child(list_box)
        box.append(scrolled)

        def open_dialog(_button: Any) -> None:
            dialog = Gtk.Window(title="Save As", transient_for=window, modal=True)
            dialog.set_default_size(300, 120)
            log_input(dialog)
            content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            file_entry = named(Gtk.Entry(), "File name")
            file_entry.set_placeholder_text("File name")
            content.append(file_entry)
            row = Gtk.Box(spacing=6)
            cancel = named(Gtk.Button(label="Cancel"), "Cancel")
            confirm = named(Gtk.Button(label="Save"), "Save")
            cancel.connect("clicked", lambda _b: dialog.destroy())
            confirm.connect("clicked", lambda _b: dialog.destroy())
            row.append(cancel)
            row.append(confirm)
            content.append(row)
            dialog.set_child(content)
            dialog.present()

        save_as = named(Gtk.Button(label="Save As..."), "Save As...")
        save_as.connect("clicked", open_dialog)
        box.append(save_as)

        def on_map(widget: Any) -> None:
            xid = int(GdkX11.X11Surface.get_xid(widget.get_surface()))
            emit({"event": "ready", "window": xid, "pid": os.getpid()})

        window.connect("map", on_map)
        window.present()

    app = Gtk.Application(
        application_id="org.glasshand.KeylogGtk4", flags=Gio.ApplicationFlags.NON_UNIQUE
    )
    app.connect("activate", build)
    return int(app.run(None))


if __name__ == "__main__":
    sys.exit(main())
