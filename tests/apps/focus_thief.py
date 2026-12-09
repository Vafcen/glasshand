"""Window that steals the input focus after a delay (FOCUS_CHANGED tests).

Run with the project's Python::

    python -I focus_thief.py --display :99 --delay-ms 300 --out events.jsonl

It appends ``{"event": "armed"}`` to ``--out`` when it starts counting, then maps a window and
takes the input focus ``--delay-ms`` later and appends ``{"event": "stolen", "window": <id>}``.
It runs until it is terminated. It never sends key events.
"""

import argparse
import json
import sys
import time

from Xlib import X
from Xlib import display as xdisplay


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--display", required=True)
    parser.add_argument("--delay-ms", type=int, required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    display = xdisplay.Display(f"unix{args.display}")
    screen = display.screen()
    window = screen.root.create_window(
        400,
        10,
        200,
        100,
        0,
        screen.root_depth,
        X.InputOutput,
        X.CopyFromParent,
        background_pixel=screen.black_pixel,
        event_mask=X.StructureNotifyMask,
    )
    window.set_wm_name("glasshand focus thief")
    display.sync()
    with open(args.out, "a", encoding="utf-8") as out:
        out.write(json.dumps({"event": "armed"}) + "\n")
        out.flush()
        time.sleep(args.delay_ms / 1000)
        window.map()
        display.sync()
        while display.next_event().type != X.MapNotify:
            pass
        display.set_input_focus(window, X.RevertToParent, X.CurrentTime)
        display.sync()
        out.write(json.dumps({"event": "stolen", "window": int(window.id)}) + "\n")
        out.flush()
        while True:
            display.next_event()


if __name__ == "__main__":
    sys.exit(main())
