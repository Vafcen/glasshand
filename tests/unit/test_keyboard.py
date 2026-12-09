"""Unit tests for input/keyboard.py with a fake X server and a fake journal (K1, K8, ordering).

One ``World`` plays both the X server (keys down) and the guardian (journal held set) and
keeps one shared event log, so the tests can assert the order of journal and XTest calls and
the invariants "nothing down after the call" and "journal knows a superset of what is down".
"""

import ast
from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import glasshand.input.keyboard as keyboard_module
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.input.keyboard import CHUNK_CHARS, Keyboard
from glasshand.input.keymap import Keymap, KeyStroke
from glasshand.x11.connection import KeyboardMapping

ESCAPE = 0xFF1B
NAMED_KEYSYMS = {
    "return": 0xFF0D,
    "tab": 0xFF09,
    "escape": ESCAPE,
    "backspace": 0xFF08,
    "delete": 0xFFFF,
    "insert": 0xFF63,
    "home": 0xFF50,
    "left": 0xFF51,
    "up": 0xFF52,
    "right": 0xFF53,
    "down": 0xFF54,
    "page_up": 0xFF55,
    "page_down": 0xFF56,
    "end": 0xFF57,
    "menu": 0xFF67,
    "pause": 0xFF13,
    "sysrq": 0xFF15,
    **{f"f{n}": 0xFFBE + n - 1 for n in range(1, 13)},
}
KEYSYM_SHIFT_L = 0xFFE1
KEYSYM_CONTROL_L = 0xFFE3
KEYSYM_ALT_L = 0xFFE9
KEYSYM_SUPER_L = 0xFFEB
KEYSYM_LEVEL3 = 0xFE03
KEYSYM_PRINT = 0xFF61
KEYSYM_EURO = 0x20AC


class Layout:
    """A synthetic US-like keyboard: ``codes`` maps a name to its keycode."""

    def __init__(self, *, drop: frozenset[int] = frozenset(), extra_rows: int = 0) -> None:
        rows: list[tuple[int, ...]] = []
        self.codes: dict[str, int] = {}

        def add(name: str, *keysyms: int) -> None:
            if keysyms[0] in drop:
                return
            self.codes[name] = 8 + len(rows)
            rows.append(keysyms)

        add("shift", KEYSYM_SHIFT_L)
        add("ctrl", KEYSYM_CONTROL_L)
        add("alt", KEYSYM_ALT_L)
        add("super", KEYSYM_SUPER_L)
        add("altgr", KEYSYM_LEVEL3)
        for letter in "abcdfghijklmnopqrstuvwxyz":
            add(letter, ord(letter), ord(letter.upper()))
        add("e", ord("e"), ord("E"), 0, 0, KEYSYM_EURO)  # AltGr+e = EuroSign
        for digit, shifted in zip("1234567890", "!@#$%^&*()", strict=True):
            add(digit, ord(digit), ord(shifted))
        add("=", ord("="), ord("+"))
        add("space", ord(" "))
        for name, keysym in NAMED_KEYSYMS.items():
            if name == "sysrq":
                add("print", KEYSYM_PRINT)  # only Print exists: sysrq must fall back to it
            else:
                add(name, keysym)
        for _ in range(extra_rows):
            add(f"spare{len(rows)}", 0)
        self.mapping = KeyboardMapping(
            min_keycode=8, max_keycode=8 + len(rows) - 1, keysyms=tuple(rows)
        )
        self.names = {code: name for name, code in self.codes.items()}


LAYOUT = Layout()


class Fault(Exception):
    """An injected failure."""


class World:
    """Fake X server + fake guardian journal sharing one log.

    The ``fail_at``-th operation (counting every journal, XTest, focus and pacing call) raises
    ``exc`` once, before or after its effect. ``release_fails`` makes every release of those
    keycodes fail.
    """

    def __init__(
        self,
        layout: Layout = LAYOUT,
        *,
        fail_at: int | None = None,
        after_effect: bool = False,
        exc: type[BaseException] = Fault,
        release_fails: frozenset[int] = frozenset(),
    ) -> None:
        self.layout = layout
        self.fail_at = fail_at
        self.after_effect = after_effect
        self.exc = exc
        self.release_fails = release_fails
        self.ops = 0
        self.fault_hit: tuple[str, bool] | None = None
        self.log: list[tuple[str, int]] = []
        self.down: set[int] = set()
        self.held: set[int] = set()
        self.violations: list[str] = []
        self.focus_calls = 0
        self.pacing: list[int] = []
        self.conn = _Conn(self)
        self.journal = _Journal(self)
        self.keyboard = Keyboard(self.conn, self.journal)

    def op(self, name: str, effect: Callable[[], None]) -> None:
        index = self.ops
        self.ops += 1
        hit = index == self.fail_at
        if hit and not self.after_effect:
            self.fault_hit = (name, False)
            raise self.exc
        effect()
        if hit:
            self.fault_hit = (name, True)
            raise self.exc

    def presses(self) -> list[int]:
        return [code for kind, code in self.log if kind == "press"]

    def focus_check(self, answers: list[bool] | None = None) -> bool:
        def effect() -> None:
            self.focus_calls += 1

        self.op("focus", effect)
        return True if answers is None else answers[min(self.focus_calls, len(answers)) - 1]

    def before_chunk(self, count: int) -> None:
        self.op("pacing", lambda: self.pacing.append(count))
        self.log.append(("pacing", count))


class _Conn:
    def __init__(self, world: World) -> None:
        self._world = world

    def keyboard_mapping(self) -> KeyboardMapping:
        return self._world.layout.mapping

    def fake_key(self, keycode: int, press: bool) -> None:
        world = self._world
        if press:

            def do_press() -> None:
                if keycode not in world.held:
                    world.violations.append(f"press {keycode} not journaled")
                world.down.add(keycode)
                world.log.append(("press", keycode))

            world.op("press", do_press)
        else:

            def do_release() -> None:
                if keycode in world.release_fails:
                    raise Fault
                world.down.discard(keycode)
                world.log.append(("release", keycode))

            world.op("release", do_release)


class _Journal:
    def __init__(self, world: World) -> None:
        self._world = world

    def down_key(self, keycode: int) -> None:
        world = self._world

        def effect() -> None:
            world.held.add(keycode)
            world.log.append(("jdown", keycode))

        world.op("journal_down", effect)

    def up_key(self, keycode: int) -> None:
        world = self._world

        def effect() -> None:
            if keycode in world.down:
                world.violations.append(f"journal UP {keycode} while still down")
            world.held.discard(keycode)
            world.log.append(("jup", keycode))

        world.op("journal_up", effect)


def _codes(*names: str) -> list[int]:
    return [LAYOUT.codes[name] for name in names]


def _stroke_log(*names: str) -> list[tuple[str, int]]:
    """Expected log of keys pressed in order and released in reverse, fully journaled."""
    codes = _codes(*names)
    log: list[tuple[str, int]] = []
    for code in codes:
        log += [("jdown", code), ("press", code)]
    for code in reversed(codes):
        log += [("release", code), ("jup", code)]
    return log


# --------------------------------------------------------------------------------------------
# press_chord
# --------------------------------------------------------------------------------------------


def test_chord_presses_modifiers_first_and_releases_in_reverse() -> None:
    world = World()
    world.keyboard.press_chord("ctrl+shift+t")
    assert world.log == _stroke_log("ctrl", "shift", "t")
    assert world.down == set()
    assert world.held == set()
    assert world.violations == []


def test_chord_is_case_insensitive_and_accepts_aliases_and_sides() -> None:
    world = World()
    world.keyboard.press_chord("Control_R+Left_Shift+T")
    assert world.log == _stroke_log("ctrl", "shift", "t")


def test_bare_modifier_chord_is_pressed_and_released_alone() -> None:
    world = World()
    world.keyboard.press_chord("Super")
    assert world.log == _stroke_log("super")


def test_duplicate_keys_are_pressed_once() -> None:
    world = World()
    world.keyboard.press_chord("shift+plus")  # "+" needs Shift, which is already named
    assert world.log == _stroke_log("shift", "=")


def test_two_names_for_the_same_key_press_it_once() -> None:
    world = World()
    world.keyboard.press_chord("=+plus")  # "=" and "+" are the same key (the latter shifted)
    assert world.log == _stroke_log("shift", "=")


def test_character_needing_altgr_adds_the_level3_key() -> None:
    world = World()
    world.keyboard.press_chord("ctrl+€")
    assert world.log == _stroke_log("ctrl", "altgr", "e")


@pytest.mark.parametrize("name", sorted(NAMED_KEYSYMS))
def test_every_named_key_can_be_pressed(name: str) -> None:
    world = World()
    world.keyboard.press_chord(f"alt+{name}")
    target = "print" if name == "sysrq" else name
    assert world.log == _stroke_log("alt", target)


def test_aliases_of_named_keys_resolve() -> None:
    world = World()
    world.keyboard.press_chord("ctrl+Esc")
    assert world.log == _stroke_log("ctrl", "escape")


def test_multi_key_chord_presses_keys_in_name_order() -> None:
    world = World()
    world.keyboard.press_chord("alt+sysrq+s")
    assert world.log == _stroke_log("alt", "s", "print")


@pytest.mark.parametrize("chord", ["", "ctrl++", "+t", "   "])
def test_malformed_chord_is_invalid_args_and_presses_nothing(chord: str) -> None:
    world = World()
    with pytest.raises(GlasshandError) as info:
        world.keyboard.press_chord(chord)
    assert info.value.code is ErrorCode.INVALID_ARGS
    assert world.log == []


def test_unknown_key_name_is_invalid_args_and_presses_nothing() -> None:
    world = World()
    with pytest.raises(GlasshandError) as info:
        world.keyboard.press_chord("ctrl+nosuchkey")
    assert info.value.code is ErrorCode.INVALID_ARGS
    assert world.log == []


def test_unmappable_character_is_rejected_before_pressing_the_modifier() -> None:
    world = World()
    with pytest.raises(GlasshandError) as info:
        world.keyboard.press_chord("ctrl+ж")
    assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
    assert world.log == []


@pytest.mark.parametrize(
    ("missing", "chord"),
    [
        (KEYSYM_CONTROL_L, "ctrl+a"),
        (KEYSYM_ALT_L, "alt+a"),
        (KEYSYM_SUPER_L, "super+a"),
        (KEYSYM_LEVEL3, "altgr+a"),
        (0xFFBE + 4, "f5"),  # a named key the layout lacks
    ],
)
def test_missing_key_on_the_layout_is_invalid_args_and_presses_nothing(
    missing: int, chord: str
) -> None:
    world = World(Layout(drop=frozenset({missing})))
    with pytest.raises(GlasshandError) as info:
        world.keyboard.press_chord(chord)
    assert info.value.code is ErrorCode.INVALID_ARGS
    assert world.log == []


def test_layout_is_read_on_every_call() -> None:
    world = World()
    world.keyboard.press_chord("a")
    world.layout = Layout(extra_rows=3)
    world.keyboard.press_chord("a")
    assert world.log[1][1] == world.log[-1][1] == LAYOUT.codes["a"]  # same layout shape
    assert world.violations == []


# --------------------------------------------------------------------------------------------
# K1 and failure paths
# --------------------------------------------------------------------------------------------


def _first_op_index(chord: str, name: str, code_name: str) -> int:
    """Index of the first ``name`` operation on ``code_name`` in a clean run of ``chord``."""
    ops: list[tuple[str, int]] = []
    probe = World()
    probe.keyboard.press_chord(chord)
    for kind, code in probe.log:
        ops.append((kind, code))
    # One operation per log entry here (no focus or pacing calls in a chord).
    return ops.index((name, LAYOUT.codes[code_name]))


@pytest.mark.parametrize("after_effect", [False, True])
def test_k1_exception_between_modifier_down_and_key_down_releases_everything(
    after_effect: bool,
) -> None:
    fail_at = _first_op_index("ctrl+shift+t", "jdown", "t")  # right before the key goes down
    world = World(fail_at=fail_at, after_effect=after_effect)
    with pytest.raises(Fault):
        world.keyboard.press_chord("ctrl+shift+t")
    assert world.down == set()
    assert world.violations == []
    assert LAYOUT.codes["t"] not in world.presses()
    assert set(world.presses()) == set(_codes("ctrl", "shift"))
    if not after_effect:
        assert world.held == set()


@pytest.mark.parametrize("exc", [Fault, KeyboardInterrupt, SystemExit])
def test_interrupt_when_the_key_is_pressed_releases_everything(exc: type[BaseException]) -> None:
    fail_at = _first_op_index("ctrl+shift+t", "press", "t")
    world = World(fail_at=fail_at, after_effect=True, exc=exc)
    with pytest.raises(exc):
        world.keyboard.press_chord("ctrl+shift+t")
    assert world.down == set()
    assert world.held == set()
    assert world.violations == []


def test_journal_refusing_the_down_means_the_key_is_not_pressed() -> None:
    fail_at = _first_op_index("ctrl+t", "jdown", "t")
    world = World(fail_at=fail_at)
    with pytest.raises(Fault):
        world.keyboard.press_chord("ctrl+t")
    assert world.presses() == _codes("ctrl")
    assert world.down == set()
    assert world.held == set()


def test_failed_release_is_retried_once() -> None:
    fail_at = _first_op_index("ctrl+t", "release", "t")
    world = World(fail_at=fail_at)  # first release attempt of "t" raises, the retry works
    world.keyboard.press_chord("ctrl+t")
    assert world.down == set()
    assert world.held == set()
    assert world.violations == []


def test_interrupt_during_release_is_retried_then_reraised() -> None:
    fail_at = _first_op_index("ctrl+t", "release", "t")
    world = World(fail_at=fail_at, exc=KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        world.keyboard.press_chord("ctrl+t")
    assert world.down == set()  # the retry released the key; the interrupt is not swallowed


def test_release_that_keeps_failing_still_releases_the_other_keys_and_keeps_the_journal() -> None:
    stuck = LAYOUT.codes["shift"]
    world = World(release_fails=frozenset({stuck}))
    with pytest.raises(Fault):
        world.keyboard.press_chord("ctrl+shift+t")
    assert world.down == {stuck}  # the server really refused: the guardian must handle it
    assert world.held == {stuck}  # ... so its UP was not journaled, the others' were
    assert ("jup", stuck) not in world.log
    for name in ("ctrl", "t"):
        assert ("jup", LAYOUT.codes[name]) in world.log


# --------------------------------------------------------------------------------------------
# Ordering
# --------------------------------------------------------------------------------------------


def _assert_ordering(log: list[tuple[str, int]]) -> None:
    for code in {code for kind, code in log if kind in ("jdown", "press", "release", "jup")}:
        events = [kind for kind, other in log if other == code and kind != "pacing"]
        assert events == ["jdown", "press", "release", "jup"] * (len(events) // 4), code


def test_ordering_journal_down_before_press_and_release_before_journal_up() -> None:
    world = World()
    world.keyboard.press_chord("ctrl+alt+shift+super+altgr+a")
    _assert_ordering(world.log)
    world = World()
    world.keyboard.type_text("Hello World! 42 €", world.focus_check)
    _assert_ordering(world.log)
    assert world.violations == []


# --------------------------------------------------------------------------------------------
# type_text
# --------------------------------------------------------------------------------------------


def test_type_text_types_each_character_with_its_modifiers_only() -> None:
    world = World()
    world.keyboard.type_text("aB€", world.focus_check)
    expected = (
        _stroke_log("a")
        + _stroke_log("shift", "b")
        + _stroke_log("altgr", "e")  # EuroSign sits on AltGr+e
    )
    assert world.log == expected


def test_type_text_paces_per_chunk_and_checks_focus_per_character() -> None:
    world = World()
    text = "x" * (CHUNK_CHARS * 2 + 5)
    world.keyboard.type_text(text, world.focus_check, before_chunk=world.before_chunk)
    assert world.pacing == [CHUNK_CHARS, CHUNK_CHARS, 5]
    assert world.focus_calls == len(text)
    pacing_positions = [i for i, (kind, _) in enumerate(world.log) if kind == "pacing"]
    assert len(pacing_positions) == 3
    assert len(world.presses()) == len(text)


def test_type_text_works_without_a_pacing_hook() -> None:
    world = World()
    world.keyboard.type_text("abc", world.focus_check)
    assert len(world.presses()) == 3


def test_type_text_of_nothing_calls_nothing() -> None:
    world = World()
    world.keyboard.type_text("", world.focus_check, before_chunk=world.before_chunk)
    assert world.log == []
    assert world.focus_calls == 0


def test_unmappable_character_aborts_before_anything_is_pressed_or_checked() -> None:
    world = World()
    with pytest.raises(GlasshandError) as info:
        world.keyboard.type_text("abc😀", world.focus_check, before_chunk=world.before_chunk)
    assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
    assert world.log == []
    assert world.focus_calls == 0


def test_check_text_validates_the_whole_text_and_presses_nothing() -> None:
    world = World()
    world.keyboard.check_text("a" * (CHUNK_CHARS * 3))
    with pytest.raises(GlasshandError) as info:
        world.keyboard.check_text("a" * (CHUNK_CHARS * 3) + "😀")
    assert info.value.code is ErrorCode.UNMAPPABLE_CHAR
    assert world.log == []


@pytest.mark.parametrize("typed", [0, 1, 7, CHUNK_CHARS, CHUNK_CHARS * 2 + 3])
def test_focus_change_stops_typing_at_the_next_character_with_nothing_down(typed: int) -> None:
    world = World()
    text = "a" * (CHUNK_CHARS * 3)
    answers = [True] * typed + [False]  # the check before character ``typed`` fails
    with pytest.raises(GlasshandError) as info:
        world.keyboard.type_text(text, lambda: world.focus_check(answers))
    assert info.value.code is ErrorCode.FOCUS_CHANGED
    assert world.focus_calls == typed + 1
    assert len(world.presses()) == typed  # exactly the characters checked before the change
    assert world.down == set()
    assert world.held == set()


def test_focus_failing_on_the_first_chunk_types_nothing() -> None:
    world = World()
    with pytest.raises(GlasshandError) as info:
        world.keyboard.type_text("hello", lambda: False)
    assert info.value.code is ErrorCode.FOCUS_CHANGED
    assert world.log == []


def test_a_keyboard_without_the_planned_modifier_is_rejected_before_pressing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Keymap itself never plans such a stroke; this is the safety net in the typer.
    world = World(Layout(drop=frozenset({KEYSYM_SHIFT_L, KEYSYM_LEVEL3})))
    for stroke in (
        KeyStroke(30, shift=True, level3=False),
        KeyStroke(30, shift=False, level3=True),
    ):
        monkeypatch.setattr(Keymap, "plan", lambda _self, _text, s=stroke: [s])
        with pytest.raises(GlasshandError) as info:
            world.keyboard.type_text("a", world.focus_check)
        assert info.value.code is ErrorCode.INVALID_ARGS
    assert world.log == []


# --------------------------------------------------------------------------------------------
# K8: random chords and texts with random injected faults
# --------------------------------------------------------------------------------------------

CHORDS = [
    "ctrl+shift+t",
    "ctrl+alt+Delete",
    "shift+plus",
    "alt+f4",
    "super",
    "ctrl+€",
    "a",
    "alt+sysrq+s",
    "ctrl+nosuchkey",  # fails while planning: the error path must also leave nothing down
]
TEXT_ALPHABET = "abcXYZ019 !@#€=ñ😀"  # includes unmappable characters (ñ, emoji)

actions = st.one_of(
    st.tuples(st.just("chord"), st.sampled_from(CHORDS)),
    st.tuples(st.just("text"), st.text(alphabet=TEXT_ALPHABET, max_size=45)),
)


@settings(max_examples=300, deadline=None)
@given(
    steps=st.lists(actions, min_size=1, max_size=4),
    fail_at=st.one_of(st.none(), st.integers(min_value=0, max_value=200)),
    after_effect=st.booleans(),
    exc=st.sampled_from([Fault, KeyboardInterrupt]),
    focus_ok=st.lists(st.booleans(), min_size=1, max_size=4),
)
def test_k8_random_calls_and_faults_never_leave_a_key_down(
    steps: list[tuple[str, str]],
    fail_at: int | None,
    after_effect: bool,
    exc: type[BaseException],
    focus_ok: list[bool],
) -> None:
    world = World(fail_at=fail_at, after_effect=after_effect, exc=exc)
    for kind, payload in steps:
        try:
            if kind == "chord":
                world.keyboard.press_chord(payload)
            else:
                world.keyboard.type_text(
                    payload,
                    lambda: world.focus_check(focus_ok),
                    before_chunk=world.before_chunk,
                )
        except (Fault, KeyboardInterrupt, GlasshandError):
            pass
        assert world.down == set()
        assert world.violations == []
        assert world.down <= world.held  # the journal always knows a superset
    # The journal ends empty, except where the fault hit the journal itself (a lost UP, or a
    # DOWN the guardian recorded but the worker never saw acknowledged) or an interrupt hit a
    # release: those are the cases the guardian cleans up, always in the safe direction.
    lost = {("journal_up", False), ("journal_down", True)}
    if world.fault_hit in lost or (
        world.fault_hit is not None and world.fault_hit[0] == "release" and exc is KeyboardInterrupt
    ):
        return
    assert world.held == set()


# --------------------------------------------------------------------------------------------
# What this module must never do
# --------------------------------------------------------------------------------------------


def test_source_has_no_sendevent_remap_or_clipboard() -> None:
    tree = ast.parse(Path(keyboard_module.__file__).read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):  # identifiers and imports only: docstrings may name the rules
        if isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.alias):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
        elif isinstance(node, ast.FunctionDef):
            names.add(node.name)
    joined = " ".join(sorted(names)).lower()
    for forbidden in (
        "send_event",
        "sendevent",
        "change_keyboard_mapping",
        "set_modifier_mapping",
        "clipboard",
        "selection",
        "xlib",
    ):
        assert forbidden not in joined, forbidden
