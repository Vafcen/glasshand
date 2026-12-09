"""Stop hotkey grabber and the X facade's grab support, with fakes (no X server)."""

from types import SimpleNamespace
from typing import Any

import pytest
from Xlib import X
from Xlib import error as xerror

from glasshand.guardian.hotkey import HotkeyError, HotkeyGrabber, lock_variants, resolve_chord
from glasshand.security.policy import parse_chord
from glasshand.x11.connection import (
    MASK_CONTROL,
    MASK_LOCK,
    MASK_MOD1,
    MASK_MOD2,
    MASK_MOD4,
    MASK_MOD5,
    MASK_SHIFT,
    KeyboardMapping,
    KeyPressEvent,
    XConnection,
    keysym_for_name,
)

PAUSE, END, KEY_A = 0xFF13, 0xFF57, 0x61
CAS = MASK_CONTROL | MASK_MOD1 | MASK_SHIFT  # ctrl+alt+shift
PAUSE_CODE, END_CODE = 127, 115
DEFAULT = ("ctrl+alt+shift+Pause", "ctrl+alt+shift+End")


def mapping() -> KeyboardMapping:
    rows: list[tuple[int, ...]] = [(0, 0)] * (255 - 8 + 1)
    rows[PAUSE_CODE - 8] = (PAUSE, 0)
    rows[END_CODE - 8] = (END, 0)
    rows[30 - 8] = (KEY_A, 0x41)
    rows[31 - 8] = (0x62, KEY_A)  # 'a' only in column 1
    return KeyboardMapping(8, 255, tuple(rows))


class FakeGrabs:
    """Records grabs; ``refuse`` lists (keycode, mask) pairs the 'server' rejects."""

    def __init__(self, refuse: set[tuple[int, int]] | None = None) -> None:
        self.refuse = refuse or set()
        self.held: set[tuple[int, int]] = set()
        self.events: list[KeyPressEvent] = []

    def keyboard_mapping(self) -> KeyboardMapping:
        return mapping()

    def grab_key(self, keycode: int, modifiers: int) -> bool:
        if (keycode, modifiers) in self.refuse:
            return False
        self.held.add((keycode, modifiers))
        return True

    def ungrab_key(self, keycode: int, modifiers: int) -> None:
        self.held.discard((keycode, modifiers))

    def drain_key_presses(self) -> tuple[KeyPressEvent, ...]:
        events, self.events = tuple(self.events), []
        return events

    def fileno(self) -> int:
        return 42


def test_lock_variants_cover_numlock_and_capslock() -> None:
    assert set(lock_variants(CAS)) == {
        CAS,
        CAS | MASK_MOD2,
        CAS | MASK_LOCK,
        CAS | MASK_MOD2 | MASK_LOCK,
    }


def test_resolve_chord_masks_and_keycode() -> None:
    chord = parse_chord("ctrl+alt+shift+super+altgr+Pause")
    code, mask = resolve_chord(chord, mapping())
    assert code == PAUSE_CODE
    assert mask == CAS | MASK_MOD4 | MASK_MOD5


def test_resolve_prefers_unshifted_column() -> None:
    assert resolve_chord(parse_chord("ctrl+a"), mapping()) == (30, MASK_CONTROL)


def test_resolve_falls_back_to_other_column() -> None:
    m = KeyboardMapping(8, 9, ((0x62, KEY_A), (0, 0)))
    assert resolve_chord(parse_chord("a"), m) == (8, 0)


@pytest.mark.parametrize(
    ("text", "message"),
    [("ctrl+alt", "exactly one"), ("ctrl+a+b", "exactly one"), ("ctrl+nosuchkey", "unknown key")],
)
def test_resolve_rejects_bad_chords(text: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        resolve_chord(parse_chord(text), mapping())


def test_resolve_rejects_key_not_on_keyboard() -> None:
    with pytest.raises(ValueError, match="not on the keyboard"):
        resolve_chord(parse_chord("ctrl+f5"), mapping())


def test_start_grabs_every_lock_combination_of_both_chords() -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, DEFAULT)
    assert grabber.start() == DEFAULT
    assert grabber.grabbed == DEFAULT
    assert grabber.warnings == ()
    assert fake.held == {
        (code, mask) for code in (PAUSE_CODE, END_CODE) for mask in lock_variants(CAS)
    }
    assert len(fake.held) == 8


def test_one_chord_refused_is_a_warning_and_rolls_back_its_variants() -> None:
    fake = FakeGrabs(refuse={(END_CODE, CAS | MASK_LOCK)})
    grabber = HotkeyGrabber(fake, DEFAULT)
    assert grabber.start() == ("ctrl+alt+shift+Pause",)
    assert len(grabber.warnings) == 1
    assert "End" in grabber.warnings[0]
    assert "BadAccess" in grabber.warnings[0]
    assert all(code == PAUSE_CODE for code, _ in fake.held)
    assert len(fake.held) == 4  # the End variants grabbed before the refusal were released


def test_all_chords_refused_raises() -> None:
    fake = FakeGrabs(refuse={(PAUSE_CODE, CAS), (END_CODE, CAS)})
    grabber = HotkeyGrabber(fake, DEFAULT)
    with pytest.raises(HotkeyError, match="no emergency-stop hotkey"):
        grabber.start()
    assert fake.held == set()
    assert len(grabber.warnings) == 2


def test_unusable_chords_are_warnings_and_all_unusable_raises() -> None:
    grabber = HotkeyGrabber(FakeGrabs(), ("ctrl++", "ctrl+f5"))
    with pytest.raises(HotkeyError) as info:
        grabber.start()
    assert "empty element" in str(info.value)
    assert "not on the keyboard" in str(info.value)


def test_no_chords_configured_raises() -> None:
    with pytest.raises(HotkeyError, match="no stop hotkey is configured"):
        HotkeyGrabber(FakeGrabs(), ()).start()


def test_bad_chord_next_to_good_one_only_warns() -> None:
    grabber = HotkeyGrabber(FakeGrabs(), ("ctrl+f5", DEFAULT[0]))
    assert grabber.start() == (DEFAULT[0],)
    assert len(grabber.warnings) == 1


def test_duplicate_chords_are_grabbed_once() -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, (DEFAULT[0], DEFAULT[0]))
    assert grabber.start() == (DEFAULT[0],)
    assert len(fake.held) == 4


def test_start_twice_is_an_error() -> None:
    grabber = HotkeyGrabber(FakeGrabs(), DEFAULT)
    grabber.start()
    with pytest.raises(RuntimeError, match="already"):
        grabber.start()


@pytest.mark.parametrize("lock", [0, MASK_MOD2, MASK_LOCK, MASK_MOD2 | MASK_LOCK])
@pytest.mark.parametrize("code", [PAUSE_CODE, END_CODE])
def test_poll_sees_the_chord_in_any_lock_state(code: int, lock: int) -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, DEFAULT)
    grabber.start()
    assert grabber.poll() is False
    fake.events = [KeyPressEvent(code, CAS | lock)]
    assert grabber.poll() is True
    assert grabber.poll() is False  # drained


def test_poll_ignores_other_keys_and_modifiers() -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, DEFAULT)
    grabber.start()
    fake.events = [KeyPressEvent(30, CAS), KeyPressEvent(PAUSE_CODE, MASK_CONTROL)]
    assert grabber.poll() is False
    fake.events = [KeyPressEvent(30, CAS), KeyPressEvent(END_CODE, CAS)]
    assert grabber.poll() is True


def test_poll_ignores_button_and_group_bits() -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, DEFAULT)
    grabber.start()
    fake.events = [KeyPressEvent(PAUSE_CODE, CAS | 0x100 | 0x2000)]
    assert grabber.poll() is True


def test_stop_releases_all_grabs_and_fileno_is_passed_through() -> None:
    fake = FakeGrabs()
    grabber = HotkeyGrabber(fake, DEFAULT)
    grabber.start()
    assert grabber.fileno() == 42
    grabber.stop()
    assert fake.held == set()
    assert grabber.grabbed == ()


# -- facade ---------------------------------------------------------------------------------


class FakeRoot:
    def __init__(self, error: Exception | None) -> None:
        self.error = error
        self.calls: list[tuple[str, int, int]] = []

    def grab_key(
        self, keycode: int, modifiers: int, owner: bool, pointer: int, keyboard: int, **kw: Any
    ) -> None:
        self.calls.append(("grab", keycode, modifiers))
        assert owner is True
        assert (pointer, keyboard) == (X.GrabModeAsync, X.GrabModeAsync)
        if self.error is not None:
            assert kw["onerror"](self.error, None)

    def ungrab_key(self, keycode: int, modifiers: int) -> None:
        self.calls.append(("ungrab", keycode, modifiers))


class FakeDisplay:
    def __init__(self, error: Exception | None = None) -> None:
        self.root = FakeRoot(error)
        self.display = SimpleNamespace(
            info=SimpleNamespace(min_keycode=8, max_keycode=255),
            socket=SimpleNamespace(shutdown=lambda how: None),
        )
        self.queue: list[Any] = []
        self.syncs = 0

    def screen(self) -> SimpleNamespace:
        return SimpleNamespace(root=self.root)

    def sync(self) -> None:
        self.syncs += 1

    def pending_events(self) -> int:
        return len(self.queue)

    def next_event(self) -> Any:
        return self.queue.pop(0)

    def fileno(self) -> int:
        return 7


def test_facade_grab_success_syncs() -> None:
    display = FakeDisplay()
    conn = XConnection(display, 1.0)
    assert conn.grab_key(127, CAS) is True
    assert display.root.calls == [("grab", 127, CAS)]
    assert display.syncs == 1


def test_facade_grab_badaccess_returns_false() -> None:
    error: Exception = xerror.BadAccess.__new__(xerror.BadAccess)
    conn = XConnection(FakeDisplay(error), 1.0)
    assert conn.grab_key(127, CAS) is False


def test_facade_grab_rejects_keycode_outside_range() -> None:
    conn = XConnection(FakeDisplay(), 1.0)
    with pytest.raises(ValueError, match="outside"):
        conn.grab_key(7, 0)


def test_facade_ungrab_and_fileno() -> None:
    display = FakeDisplay()
    conn = XConnection(display, 1.0)
    conn.ungrab_key(127, CAS)
    assert display.root.calls == [("ungrab", 127, CAS)]
    assert display.syncs == 1
    assert conn.fileno() == 7


def test_facade_drain_returns_only_key_presses() -> None:
    display = FakeDisplay()
    display.queue = [
        SimpleNamespace(type=X.KeyPress, detail=127, state=CAS),
        SimpleNamespace(type=X.MappingNotify, detail=0, state=0),
        SimpleNamespace(type=X.KeyRelease, detail=127, state=CAS),
    ]
    conn = XConnection(display, 1.0)
    assert conn.drain_key_presses() == (KeyPressEvent(127, CAS),)
    assert conn.drain_key_presses() == ()


@pytest.mark.parametrize(
    ("name", "keysym"),
    [("pause", PAUSE), ("Pause", PAUSE), ("end", END), ("a", KEY_A), ("page_up", 0xFF55)],
)
def test_keysym_for_name(name: str, keysym: int) -> None:
    assert keysym_for_name(name) == keysym


def test_keysym_for_unknown_name_is_zero() -> None:
    assert keysym_for_name("nosuchkey") == 0
