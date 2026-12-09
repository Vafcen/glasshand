"""Emergency-stop hotkeys: passive key grabs on the root window (DESIGN.md §1.1, §10.2).

Each configured stop chord is resolved to a keycode and a modifier mask through the CURRENT
keyboard mapping and grabbed on the guardian's own X connection. Every combination of the
NumLock (Mod2) and CapsLock (Lock) bits is grabbed as well, because X matches a grab on the exact
modifier state and the chord must fire whatever the lock state is.

* One chord that cannot be grabbed (malformed, key not on the keyboard, ``BadAccess`` because
  another client holds it) is recorded in :attr:`HotkeyGrabber.warnings` for ``status``.
* If no chord can be grabbed, :meth:`HotkeyGrabber.start` raises :class:`HotkeyError`: no hotkey,
  no bridge.
* A chord is all-or-nothing: if one lock variant is refused, the variants already grabbed are
  released again and the chord counts as failed, so ``status`` never claims more than it has.

Modifier names map to X masks as follows: ctrl=Control, shift=Shift, alt=Mod1, super=Mod4,
altgr=Mod5 (the conventional assignment; the modifier mapping is not read). The keycode is
resolved once, at ``start``; a later keyboard remap is not followed.

The grabs live as long as the connection. :meth:`HotkeyGrabber.poll` never blocks; the guardian
calls it when :meth:`HotkeyGrabber.fileno` is readable and at least every 200 ms.
"""

from collections.abc import Iterator, Sequence
from typing import Protocol

from glasshand.security.policy import Chord, ChordError, parse_chord
from glasshand.x11.connection import (
    MASK_CONTROL,
    MASK_LOCK,
    MASK_MOD1,
    MASK_MOD2,
    MASK_MOD4,
    MASK_MOD5,
    MASK_SHIFT,
    MODIFIER_BITS,
    KeyboardMapping,
    KeyPressEvent,
    keysym_for_name,
)

_MODIFIER_MASKS: dict[str, int] = {
    "ctrl": MASK_CONTROL,
    "shift": MASK_SHIFT,
    "alt": MASK_MOD1,
    "super": MASK_MOD4,
    "altgr": MASK_MOD5,
}
_LOCK_MASKS = (0, MASK_MOD2, MASK_LOCK, MASK_MOD2 | MASK_LOCK)
"""Lock states to grab: none, NumLock, CapsLock, both."""


class HotkeyError(Exception):
    """No emergency-stop chord could be grabbed; the bridge must not start."""


class KeyGrabber(Protocol):
    """What the grabber needs from the X connection (``XConnection`` provides it)."""

    def keyboard_mapping(self) -> KeyboardMapping: ...

    def grab_key(self, keycode: int, modifiers: int) -> bool: ...

    def ungrab_key(self, keycode: int, modifiers: int) -> None: ...

    def drain_key_presses(self) -> tuple[KeyPressEvent, ...]: ...

    def fileno(self) -> int: ...


def lock_variants(mask: int) -> Iterator[int]:
    """Yield ``mask`` combined with each of the four NumLock/CapsLock states."""
    for lock in _LOCK_MASKS:
        yield mask | lock


def resolve_chord(chord: Chord, mapping: KeyboardMapping) -> tuple[int, int]:
    """Return ``(keycode, modifier mask)`` for ``chord``; raise ``ValueError`` if impossible."""
    if len(chord.keys) != 1:
        msg = "a stop chord needs exactly one non-modifier key"
        raise ValueError(msg)
    (name,) = chord.keys
    mask = 0
    for modifier in chord.modifiers:
        mask |= _MODIFIER_MASKS[modifier]
    keysym = keysym_for_name(name)
    if not keysym:
        msg = f"unknown key {name!r}"
        raise ValueError(msg)
    keycodes = range(mapping.min_keycode, mapping.max_keycode + 1)
    # Prefer a keycode that has the keysym unshifted; otherwise any column.
    for keycode in keycodes:
        if mapping.for_keycode(keycode)[:1] == (keysym,):
            return keycode, mask
    for keycode in keycodes:
        if keysym in mapping.for_keycode(keycode):
            return keycode, mask
    msg = f"key {name!r} is not on the keyboard"
    raise ValueError(msg)


class HotkeyGrabber:
    """Grabs the stop chords on one X connection and reports when one is pressed."""

    def __init__(self, conn: KeyGrabber, chords: Sequence[str]) -> None:
        self._conn = conn
        self._chords = tuple(dict.fromkeys(chords))
        self._grabbed: dict[str, tuple[int, int]] = {}
        self._warnings: list[str] = []
        self._started = False

    @property
    def warnings(self) -> tuple[str, ...]:
        """One line per chord that could not be grabbed (for ``status``)."""
        return tuple(self._warnings)

    @property
    def grabbed(self) -> tuple[str, ...]:
        """The chords that are currently grabbed, in configuration order."""
        return tuple(self._grabbed)

    def start(self) -> tuple[str, ...]:
        """Grab every chord; return the ones that worked. Raise ``HotkeyError`` if none did."""
        if self._started:
            msg = "start() was already called"
            raise RuntimeError(msg)
        self._started = True
        mapping = self._conn.keyboard_mapping()
        for text in self._chords:
            try:
                keycode, mask = resolve_chord(parse_chord(text), mapping)
            except (ChordError, ValueError) as exc:
                self._warnings.append(f"stop hotkey {text!r} not grabbed: {exc}")
                continue
            if self._grab_all(keycode, mask):
                self._grabbed[text] = (keycode, mask)
            else:
                self._warnings.append(
                    f"stop hotkey {text!r} not grabbed: another client holds it (BadAccess)"
                )
        if not self._grabbed:
            detail = "; ".join(self._warnings) or "no stop hotkey is configured"
            msg = f"no emergency-stop hotkey could be grabbed: {detail}"
            raise HotkeyError(msg)
        return self.grabbed

    def poll(self) -> bool:
        """Drain pending X events without blocking; ``True`` if a stop chord was pressed."""
        pressed = False
        for event in self._conn.drain_key_presses():
            state = event.state & MODIFIER_BITS & ~(MASK_MOD2 | MASK_LOCK)
            if (event.keycode, state) in self._grabbed.values():
                pressed = True
        return pressed

    def fileno(self) -> int:
        """File descriptor to ``select`` on."""
        return self._conn.fileno()

    def stop(self) -> None:
        """Release every grab. Best effort: closing the connection releases them anyway."""
        for keycode, mask in self._grabbed.values():
            for variant in lock_variants(mask):
                self._conn.ungrab_key(keycode, variant)
        self._grabbed.clear()

    def _grab_all(self, keycode: int, mask: int) -> bool:
        done: list[int] = []
        for variant in lock_variants(mask):
            if not self._conn.grab_key(keycode, variant):
                for taken in done:
                    self._conn.ungrab_key(keycode, taken)
                return False
            done.append(variant)
        return True


__all__ = ["HotkeyError", "HotkeyGrabber", "KeyGrabber", "lock_variants", "resolve_chord"]
