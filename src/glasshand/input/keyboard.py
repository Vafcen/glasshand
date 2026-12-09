"""Chords and text typed through XTest with paired, journaled release (DESIGN.md §3.5, §5).

This is the code whose failure once left the user's keyboard locked, so the rules are few and
absolute (THREAT_MODEL.md §5.1):

* No API holds a key beyond one call. Every key goes through ``_held``, one context manager
  that journals DOWN *before* the XTest press and journals UP only *after* the XTest release
  has succeeded. Several keys are stacked on one ``ExitStack``: keys are released in reverse
  order of pressing (modifiers last), and every release is attempted even if an earlier one
  failed or an exception is already propagating.
* The journal always knows a superset of what is down. If the DOWN cannot be journaled
  (``JournalError``) nothing is pressed. If a release fails twice the UP is *not* journaled,
  so the guardian keeps the key on its list and releases it itself.
* Everything that can fail on the agent's input (chord syntax, key names, unmappable
  characters) is resolved before the first key goes down.
* No ``XSendEvent``, no keymap remapping, no clipboard: this module only calls
  ``fake_key`` and reads the keyboard mapping.

Not done here (the caller's job): the forbidden-chord and sensitive-target checks of
``security/policy.py``, the rate limiter (it is applied through ``before_chunk``), mapping
``JournalError``/``XConnectionError`` to agent-facing error codes, and signal handling in the
worker (a handler must raise into the main loop so the ``finally`` blocks below run).
"""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from typing import Protocol

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.input.keymap import (
    KEYSYM_ISO_LEVEL3_SHIFT,
    KEYSYM_RETURN,
    KEYSYM_SHIFT_L,
    KEYSYM_TAB,
    Keymap,
    KeyStroke,
)
from glasshand.security.policy import ChordError, parse_chord
from glasshand.x11.connection import KeyboardMapping

CHUNK_CHARS = 20
"""Characters per pacing chunk (DESIGN.md §5); the focus is re-checked per character."""

FocusCheck = Callable[[], bool]
"""Returns ``True`` while the intended target still has the focus."""

BeforeChunk = Callable[[int], None]
"""Pacing hook, called with the number of characters of the next chunk before it is typed."""

_MODIFIER_ORDER = ("ctrl", "alt", "shift", "super", "altgr")
"""Canonical press order of the modifiers named by a chord (released in reverse)."""

# Modifier keysyms, left variant first; the keymap is searched in this order.
_MODIFIER_KEYSYMS: dict[str, tuple[int, ...]] = {
    "ctrl": (0xFFE3, 0xFFE4),
    "alt": (0xFFE9, 0xFFEA),
    "shift": (KEYSYM_SHIFT_L, 0xFFE2),
    "super": (0xFFEB, 0xFFEC),
    "altgr": (KEYSYM_ISO_LEVEL3_SHIFT,),
}

# Chord key names (as normalised by ``parse_chord``) that are not a single character.
_NAMED_KEYSYMS: dict[str, tuple[int, ...]] = {
    "return": (KEYSYM_RETURN,),
    "tab": (KEYSYM_TAB,),
    "escape": (0xFF1B,),
    "backspace": (0xFF08,),
    "delete": (0xFFFF,),
    "insert": (0xFF63,),
    "home": (0xFF50,),
    "left": (0xFF51,),
    "up": (0xFF52,),
    "right": (0xFF53,),
    "down": (0xFF54,),
    "page_up": (0xFF55,),
    "page_down": (0xFF56,),
    "end": (0xFF57,),
    "menu": (0xFF67,),
    "pause": (0xFF13,),
    "sysrq": (0xFF15, 0xFF61),
    **{f"f{n}": (0xFFBE + n - 1,) for n in range(1, 13)},
}


class KeyboardConnection(Protocol):
    """What this module needs from ``XConnection`` (a real one satisfies it)."""

    def fake_key(self, keycode: int, press: bool) -> None: ...
    def keyboard_mapping(self) -> KeyboardMapping: ...


class KeyJournal(Protocol):
    """What this module needs from ``JournalClient``."""

    def down_key(self, keycode: int) -> None: ...
    def up_key(self, keycode: int) -> None: ...


class _Layout:
    """The current keyboard mapping seen as strokes (characters) and keycodes (names)."""

    def __init__(self, mapping: KeyboardMapping) -> None:
        self.keymap = Keymap(mapping)
        self._first_column: dict[int, int] = {}  # keysym -> lowest keycode, column 0
        self._any_column: dict[int, int] = {}  # keysym -> lowest keycode, any column
        for index, row in enumerate(mapping.keysyms):
            keycode = mapping.min_keycode + index
            for column, keysym in enumerate(row):
                if keysym == 0:
                    continue
                self._any_column.setdefault(keysym, keycode)
                if column == 0:
                    self._first_column.setdefault(keysym, keycode)

    def modifier_keycode(self, name: str) -> int:
        for keysym in _MODIFIER_KEYSYMS[name]:
            keycode = self._any_column.get(keysym)
            if keycode is not None:
                return keycode
        raise GlasshandError(ErrorCode.INVALID_ARGS, f"this keyboard has no {name} key")

    def resolve_key(self, name: str) -> KeyStroke:
        """Resolve a chord key name (single character or named key) to a stroke."""
        named = _NAMED_KEYSYMS.get(name)
        if named is not None:
            for keysym in named:
                keycode = self._first_column.get(keysym)
                if keycode is not None:
                    return KeyStroke(keycode, shift=False, level3=False)
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"this keyboard has no {name} key")
        if len(name) == 1:
            stroke = self.keymap.stroke_for(name)
            if stroke is None:
                raise GlasshandError(ErrorCode.UNMAPPABLE_CHAR, f"no key produces: {name}")
            return stroke
        raise GlasshandError(ErrorCode.INVALID_ARGS, f"unknown key name {name!r}")


def _stroke_keycodes(keymap: Keymap, stroke: KeyStroke) -> tuple[int, ...]:
    """Keycodes to press for ``stroke``, in press order: Shift, level 3 key, the key."""
    keycodes: list[int] = []
    for needed, keycode, name in (
        (stroke.shift, keymap.shift_keycode, "shift"),
        (stroke.level3, keymap.level3_keycode, "level 3"),
    ):
        if needed:
            if keycode is None:  # the keymap never plans such a stroke; kept as a safety net
                raise GlasshandError(ErrorCode.INVALID_ARGS, f"this keyboard has no {name} key")
            keycodes.append(keycode)
    keycodes.append(stroke.keycode)
    return tuple(keycodes)


class Keyboard:
    """Injects chords and text; every call returns with nothing held (see module docstring)."""

    def __init__(self, conn: KeyboardConnection, journal: KeyJournal) -> None:
        self._conn = conn
        self._journal = journal

    # -- public API ------------------------------------------------------------------

    def press_chord(self, chord: str) -> None:
        """Press the chord's modifiers, then its keys, then release everything in reverse.

        Raises ``GlasshandError(INVALID_ARGS)`` for a malformed chord or unknown key name and
        ``GlasshandError(UNMAPPABLE_CHAR)`` for a single character the layout cannot produce,
        in both cases before any key is pressed.
        """
        self._press_together(self._plan_chord(chord))

    def type_text(
        self,
        text: str,
        focus_check: FocusCheck,
        *,
        before_chunk: BeforeChunk | None = None,
    ) -> None:
        """Type ``text`` in chunks of ``CHUNK_CHARS`` characters.

        The whole text is planned first (``UNMAPPABLE_CHAR`` before anything is pressed).
        Before each chunk ``before_chunk(n)`` runs (the rate limiter may block there). Before
        each character ``focus_check()`` must return ``True`` or ``GlasshandError(FOCUS_CHANGED)``
        is raised with everything typed so far already released.
        """
        plan = self._plan_text(text)
        for start in range(0, len(plan), CHUNK_CHARS):
            chunk = plan[start : start + CHUNK_CHARS]
            if before_chunk is not None:
                before_chunk(len(chunk))
            for keycodes in chunk:
                # Checked before every character, not once per chunk: if another window takes
                # the focus, at most the character racing with the switch can go astray.
                if not focus_check():
                    raise GlasshandError(ErrorCode.FOCUS_CHANGED, "the focused window changed")
                self._press_together(keycodes)

    def check_text(self, text: str) -> None:
        """Raise ``UNMAPPABLE_CHAR`` (or ``INVALID_ARGS``) if ``text`` cannot be typed whole.

        Nothing is pressed. Callers that type a long text in several ``type_text`` calls use it
        to refuse the whole text before the first key goes down.
        """
        self._plan_text(text)

    # -- planning --------------------------------------------------------------------

    def _plan_text(self, text: str) -> list[tuple[int, ...]]:
        keymap = Keymap(self._conn.keyboard_mapping())
        # Resolved up front: a keyboard without the needed Shift/level 3 key fails here.
        return [_stroke_keycodes(keymap, stroke) for stroke in keymap.plan(text)]

    def _plan_chord(self, chord: str) -> tuple[int, ...]:
        try:
            parsed = parse_chord(chord)
        except ChordError as exc:
            raise GlasshandError(ErrorCode.INVALID_ARGS, f"bad chord: {exc}") from None
        layout = _Layout(self._conn.keyboard_mapping())
        modifiers = set(parsed.modifiers)
        keys: list[int] = []
        for name in sorted(parsed.keys):
            stroke = layout.resolve_key(name)
            if stroke.shift:
                modifiers.add("shift")
            if stroke.level3:
                modifiers.add("altgr")
            keys.append(stroke.keycode)
        ordered = [layout.modifier_keycode(name) for name in _MODIFIER_ORDER if name in modifiers]
        planned: list[int] = []
        for keycode in (*ordered, *keys):
            if keycode not in planned:  # a key cannot be pressed twice
                planned.append(keycode)
        return tuple(planned)

    # -- injection -------------------------------------------------------------------

    def _press_together(self, keycodes: tuple[int, ...]) -> None:
        """Press ``keycodes`` in order, release in reverse, all inside this call."""
        with ExitStack() as stack:
            for keycode in keycodes:
                stack.enter_context(self._held(keycode))

    @contextmanager
    def _held(self, keycode: int) -> Iterator[None]:
        """Journal DOWN, press, yield, release, journal UP: every path releases.

        If the DOWN cannot be journaled this raises before anything is pressed. The release
        runs even if the press itself raised (the server may have processed it) and whatever
        the body did, including ``KeyboardInterrupt`` raised by a signal handler. The UP is
        journaled only if the release succeeded: otherwise the guardian must keep the key.
        """
        self._journal.down_key(keycode)
        try:
            self._conn.fake_key(keycode, True)
            yield
        finally:
            self._release(keycode)
            self._journal.up_key(keycode)

    def _release(self, keycode: int) -> None:
        """XTest release; one retry after any failure, since releasing twice is harmless.

        A failure of the retry propagates. If the first failure was an interrupt (a signal
        handler raising ``KeyboardInterrupt`` or ``SystemExit``) it is re-raised once the key
        is up; an ordinary exception that the retry cured is dropped.
        """
        try:
            self._conn.fake_key(keycode, False)
        except BaseException as first:
            self._conn.fake_key(keycode, False)
            if not isinstance(first, Exception):
                raise
