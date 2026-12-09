"""Startup cleanup: release everything that may still be held (DESIGN.md §1.1, THREAT_MODEL §5.1).

Used at every start and by ``glasshand release`` after a double failure (guardian and worker
both killed). It only ever *releases*: releasing a key that is not down is harmless, pressing
is never done here.
"""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from glasshand.guardian.journal import Item, read_mirror, write_mirror
from glasshand.x11.connection import KeyboardMapping

log = logging.getLogger(__name__)

# Modifier keysyms whose keycodes are always released (Shift, Control, Alt, Meta, Super,
# Hyper, AltGr as ISO_Level3_Shift, and Mode_switch).
MODIFIER_KEYSYMS: frozenset[int] = frozenset(
    {
        0xFFE1,  # Shift_L
        0xFFE2,  # Shift_R
        0xFFE3,  # Control_L
        0xFFE4,  # Control_R
        0xFFE7,  # Meta_L
        0xFFE8,  # Meta_R
        0xFFE9,  # Alt_L
        0xFFEA,  # Alt_R
        0xFFEB,  # Super_L
        0xFFEC,  # Super_R
        0xFFED,  # Hyper_L
        0xFFEE,  # Hyper_R
        0xFE03,  # ISO_Level3_Shift
        0xFF7E,  # Mode_switch
    }
)

ALWAYS_RELEASED_BUTTONS: tuple[int, ...] = (1, 2, 3)


class ReleaseTarget(Protocol):
    """The part of ``XConnection`` this module uses."""

    def keyboard_mapping(self) -> KeyboardMapping: ...
    def fake_key(self, keycode: int, press: bool) -> None: ...
    def fake_button(self, button: int, press: bool) -> None: ...


@dataclass(frozen=True, slots=True)
class ReleaseReport:
    """What ``release_everything`` did, for logging."""

    keys_released: int
    buttons_released: int
    failures: int
    mirror_corrupt: bool
    mirror_cleared: bool


def modifier_keycodes(mapping: KeyboardMapping) -> frozenset[int]:
    """Keycodes in ``mapping`` that carry at least one modifier keysym (any column)."""
    return frozenset(
        mapping.min_keycode + index
        for index, column in enumerate(mapping.keysyms)
        if MODIFIER_KEYSYMS.intersection(column)
    )


def release_everything(conn: ReleaseTarget, mirror_path: Path) -> ReleaseReport:
    """Release mirrored keys/buttons, every modifier and buttons 1-3, then clear the mirror.

    Never raises on an individual failure: it keeps going and counts it. A corrupt mirror is
    not an error (modifiers and buttons are released anyway). The mirror is cleared only if
    every release succeeded, so a failed cleanup is retried by the next start.
    """
    state = read_mirror(mirror_path)
    failures = 0

    keycodes = set(state.keys)
    try:
        keycodes |= modifier_keycodes(conn.keyboard_mapping())
    except Exception:
        log.exception("cannot read the keyboard mapping; releasing only the mirrored keys")
        failures += 1
    buttons = set(state.buttons) | set(ALWAYS_RELEASED_BUTTONS)

    keys_released = 0
    for keycode in sorted(keycodes):
        try:
            conn.fake_key(keycode, False)
        except Exception:
            log.exception("failed to release key %d", keycode)
            failures += 1
        else:
            keys_released += 1

    buttons_released = 0
    for button in sorted(buttons):
        try:
            conn.fake_button(button, False)
        except Exception:
            log.exception("failed to release button %d", button)
            failures += 1
        else:
            buttons_released += 1

    cleared = False
    if failures == 0:
        try:
            write_mirror(mirror_path, frozenset[Item]())
            cleared = True
        except OSError:
            log.exception("cannot clear the mirror")
            failures += 1

    return ReleaseReport(keys_released, buttons_released, failures, state.corrupt, cleared)
