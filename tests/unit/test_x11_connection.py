"""Unit tests for the python-xlib facade, using a fake display (no X server needed)."""

import re
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from Xlib import X
from Xlib import error as xerror

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11 import connection
from glasshand.x11.connection import (
    KeyboardMapping,
    PointerState,
    XConnection,
    XConnectionError,
)


class FakeSocket:
    def __init__(self, gate: threading.Event | None = None, *, fail: bool = False) -> None:
        self.gate = gate
        self.fail = fail
        self.shutdowns: list[int] = []

    def shutdown(self, how: int) -> None:
        self.shutdowns.append(how)
        if self.gate is not None:
            self.gate.set()
        if self.fail:
            raise OSError


class FakeRoot:
    def query_pointer(self) -> SimpleNamespace:
        return SimpleNamespace(root_x=10, root_y=20, mask=0x100 | 0x400)

    def get_geometry(self) -> SimpleNamespace:
        return SimpleNamespace(x=0, y=0, width=2560, height=2520)


class FakeDisplay:
    """Records calls; ``block`` makes sync() wait until the socket is shut down."""

    def __init__(self, *, block: bool = False, socket_fails: bool = False) -> None:
        self.gate = threading.Event()
        self.display = SimpleNamespace(
            info=SimpleNamespace(min_keycode=8, max_keycode=10),
            socket=FakeSocket(self.gate, fail=socket_fails),
        )
        self.block = block
        self.calls: list[Any] = []
        self.closed = 0
        self.close_error: Exception | None = None
        self.extensions = {"XTEST"}
        self._root: Any = FakeRoot()

    def screen(self) -> SimpleNamespace:
        return SimpleNamespace(root=self._root)

    def has_extension(self, name: str) -> bool:
        return name in self.extensions

    def xtest_fake_input(self, event_type: int, **kwargs: Any) -> None:
        self.calls.append(("fake", event_type, kwargs["detail"], kwargs["x"], kwargs["y"]))

    def sync(self) -> None:
        self.calls.append("sync")
        if self.block:
            self.gate.wait(5)
            raise xerror.ConnectionClosedError("fake")

    def get_keyboard_mapping(self, first: int, count: int) -> list[list[int]]:
        self.calls.append(("map", first, count))
        return [[97, 65], [0, 0], [98, 66]]

    def query_keymap(self) -> list[int]:
        bits = [0] * 32
        bits[1] = 0b101  # keycodes 8 and 10
        bits[31] = 0b1000_0000  # keycode 255
        return bits

    def close(self) -> None:
        self.closed += 1
        if self.close_error is not None:
            raise self.close_error


def make(display: FakeDisplay | None = None, timeout_s: float = 1.0) -> tuple[XConnection, Any]:
    fake = display or FakeDisplay()
    return XConnection(fake, timeout_s), fake


def test_open_requires_explicit_display() -> None:
    with pytest.raises(ValueError, match="explicit local display"):
        XConnection.open("  ")


@pytest.mark.parametrize("timeout", [0, -1, 1.5])
def test_open_rejects_bad_timeout(timeout: float) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        XConnection.open(":99", timeout_s=timeout)


@pytest.mark.parametrize("error", [xerror.DisplayNameError(":x"), OSError("refused")])
def test_open_wraps_connection_failure(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    def boom(name: str) -> None:
        raise error

    monkeypatch.setattr("glasshand.x11.connection.xdisplay.Display", boom)
    with pytest.raises(XConnectionError, match="cannot open"):
        XConnection.open(":99")


def test_open_requires_xtest(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeDisplay()
    fake.extensions = set()
    monkeypatch.setattr("glasshand.x11.connection.xdisplay.Display", lambda name: fake)
    with pytest.raises(XConnectionError, match="XTEST"):
        XConnection.open(":99")
    assert fake.closed == 1


def test_open_success_uses_given_display(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeDisplay()
    seen: list[str] = []

    def opener(name: str) -> FakeDisplay:
        seen.append(name)
        return fake

    monkeypatch.setattr("glasshand.x11.connection.xdisplay.Display", opener)
    with XConnection.open(":99", timeout_s=0.5) as conn:
        assert conn.root_geometry().width == 2560
    assert seen == ["unix:99"]
    assert fake.closed == 1


def test_fake_key_press_and_release() -> None:
    conn, fake = make()
    conn.fake_key(9, press=True)
    conn.fake_key(9, press=False)
    assert fake.calls == [
        ("fake", X.KeyPress, 9, 0, 0),
        "sync",
        ("fake", X.KeyRelease, 9, 0, 0),
        "sync",
    ]


@pytest.mark.parametrize("keycode", [7, 11])
def test_fake_key_rejects_out_of_range(keycode: int) -> None:
    conn, fake = make()
    with pytest.raises(ValueError, match="keycode"):
        conn.fake_key(keycode, press=True)
    assert fake.calls == []


def test_fake_button_and_motion() -> None:
    conn, fake = make()
    conn.fake_button(1, press=True)
    conn.fake_button(1, press=False)
    conn.fake_motion(300, 200)
    assert fake.calls == [
        ("fake", X.ButtonPress, 1, 0, 0),
        "sync",
        ("fake", X.ButtonRelease, 1, 0, 0),
        "sync",
        ("fake", X.MotionNotify, 0, 300, 200),
        "sync",
    ]


@pytest.mark.parametrize("button", [0, 256])
def test_fake_button_rejects_out_of_range(button: int) -> None:
    conn, _ = make()
    with pytest.raises(ValueError, match="button"):
        conn.fake_button(button, press=True)


def test_keyboard_mapping() -> None:
    conn, fake = make()
    mapping = conn.keyboard_mapping()
    assert fake.calls == [("map", 8, 3)]
    assert (mapping.min_keycode, mapping.max_keycode) == (8, 10)
    assert mapping.for_keycode(8) == (97, 65)
    assert mapping.for_keycode(10) == (98, 66)
    with pytest.raises(KeyError):
        mapping.for_keycode(11)
    with pytest.raises(KeyError):
        mapping.for_keycode(7)


def test_query_keymap_decodes_bits() -> None:
    conn, _ = make()
    assert conn.query_keymap() == frozenset({8, 10, 255})


def test_query_pointer_and_buttons() -> None:
    conn, _ = make()
    state = conn.query_pointer()
    assert (state.x, state.y) == (10, 20)
    assert state.buttons_down == frozenset({1, 3})
    assert PointerState(0, 0, 0).buttons_down == frozenset()


def test_root_geometry() -> None:
    conn, _ = make()
    geometry = conn.root_geometry()
    assert (geometry.x, geometry.y, geometry.width, geometry.height) == (0, 0, 2560, 2520)


def test_close_is_idempotent_and_blocks_further_use() -> None:
    conn, fake = make()
    conn.close()
    conn.close()
    assert fake.closed == 1
    with pytest.raises(XConnectionError, match="closed"):
        conn.query_keymap()


@pytest.mark.parametrize("error", [OSError("gone"), xerror.ConnectionClosedError("gone")])
def test_close_swallows_teardown_errors(error: Exception) -> None:
    fake = FakeDisplay()
    fake.close_error = error
    conn, _ = make(fake)
    conn.close()


@pytest.mark.parametrize("socket_fails", [False, True])
def test_blocked_request_times_out(socket_fails: bool) -> None:
    fake = FakeDisplay(block=True, socket_fails=socket_fails)
    conn, _ = make(fake, timeout_s=0.05)
    with pytest.raises(GlasshandError) as info:
        conn.fake_motion(1, 1)
    assert info.value.code is ErrorCode.TIMEOUT
    assert fake.display.socket.shutdowns == [2]
    with pytest.raises(XConnectionError, match="timeout"):
        conn.query_pointer()


def test_errors_without_timeout_propagate() -> None:
    fake = FakeDisplay()

    def broken() -> None:
        raise RuntimeError("boom")

    fake.sync = broken  # type: ignore[method-assign]
    conn, _ = make(fake)
    with pytest.raises(RuntimeError, match="boom"):
        conn.fake_motion(1, 1)
    assert fake.display.socket.shutdowns == []


def test_keyboard_mapping_type_is_frozen() -> None:
    mapping = KeyboardMapping(8, 8, ((1,),))
    with pytest.raises(AttributeError):
        mapping.min_keycode = 9  # type: ignore[misc]


FORBIDDEN = re.compile(
    r"change_?keyboard|set_?modifier|set_?pointer_?mapping|keyboard_?control|xkb|"
    r"remap|grab_?server",
    re.IGNORECASE,
)


def test_module_never_modifies_keymap() -> None:
    source = Path(connection.__file__).read_text(encoding="utf-8")
    assert FORBIDDEN.findall(source) == []


def test_only_facade_imports_xlib() -> None:
    src = Path(connection.__file__).parents[1]
    offenders = [
        str(path.relative_to(src))
        for path in src.rglob("*.py")
        if path != Path(connection.__file__)
        and re.search(r"^\s*(from|import)\s+Xlib", path.read_text(encoding="utf-8"), re.M)
    ]
    assert offenders == []


@pytest.mark.parametrize(
    "display", ["localhost:0", "10.0.0.1:0", "tcp/host:0", ":", ":abc", " :0", ":0 "]
)
def test_open_rejects_non_local_displays(display: str) -> None:
    with pytest.raises(ValueError, match="explicit local display"):
        XConnection.open(display)


# -- grabs and menus ------------------------------------------------------------------------


class GrabRoot(FakeRoot):
    """A root whose never-mapped child answers grabs with fixed statuses."""

    def __init__(self, keyboard: int, pointer: int) -> None:
        self.answers = (keyboard, pointer)
        self.created: list[tuple[Any, ...]] = []

    def create_window(self, *args: Any, **kwargs: Any) -> SimpleNamespace:
        self.created.append((args, kwargs))
        return SimpleNamespace(
            grab_keyboard=lambda *_args: self.answers[0],
            grab_pointer=lambda *_args: self.answers[1],
        )


@pytest.mark.parametrize(
    ("keyboard", "pointer", "grabbed"),
    [
        (X.GrabNotViewable, X.GrabNotViewable, False),
        (X.AlreadyGrabbed, X.GrabNotViewable, True),
        (X.GrabNotViewable, X.AlreadyGrabbed, True),
        (X.GrabFrozen, X.GrabNotViewable, True),
        (X.GrabSuccess, X.GrabNotViewable, True),  # cannot happen; fails closed
    ],
)
def test_input_grabbed(keyboard: int, pointer: int, grabbed: bool) -> None:
    fake = FakeDisplay()
    fake._root = GrabRoot(keyboard, pointer)
    conn, _ = make(fake)
    assert conn.input_grabbed() is grabbed
    assert conn.input_grabbed() is grabbed
    (window,) = fake._root.created  # one window, for the whole connection
    assert X.InputOnly in window[0]


MENU, TOOLTIP, TYPE = 501, 502, 500


class PopupWindow:
    def __init__(self, xid: int, **attributes: Any) -> None:
        self.id = xid
        self.types = attributes.pop("types", (MENU,))
        self.gone = attributes.pop("gone", False)
        defaults = {
            "override_redirect": True, "map_state": X.IsViewable, "win_class": X.InputOutput,
        }  # fmt: skip
        self.attributes = SimpleNamespace(**(defaults | attributes))

    def get_attributes(self) -> SimpleNamespace:
        if self.gone:
            raise xerror.BadWindow(None, b"\0" * 32)
        return self.attributes

    def get_full_property(self, atom: int, prop_type: int) -> SimpleNamespace | None:
        assert atom == TYPE
        return SimpleNamespace(value=self.types) if self.types else None


@pytest.mark.parametrize(
    ("windows", "expected"),
    [
        ([], False),
        ([PopupWindow(1)], True),
        ([PopupWindow(1, types=())], True),  # untyped: GTK4 popovers of some versions
        ([PopupWindow(1), PopupWindow(2, gone=True)], True),
        ([PopupWindow(1, types=(TOOLTIP,))], False),
        ([PopupWindow(1, override_redirect=False)], False),
        ([PopupWindow(1, map_state=X.IsUnmapped)], False),
        ([PopupWindow(1, win_class=X.InputOnly)], False),
        ([PopupWindow(9)], False),  # another process
    ],
)
def test_menu_open(
    monkeypatch: pytest.MonkeyPatch, windows: list[PopupWindow], expected: bool
) -> None:
    monkeypatch.setattr(
        xerror.BadWindow, "__init__", lambda self, *_args: None
    )  # its real constructor parses a wire reply
    atoms = {"_NET_WM_WINDOW_TYPE": TYPE, "_NET_WM_WINDOW_TYPE_TOOLTIP": TOOLTIP}
    fake: Any = FakeDisplay()
    fake._root = SimpleNamespace(query_tree=lambda: SimpleNamespace(children=windows))
    fake.get_atom = atoms.__getitem__
    conn, _ = make(fake)
    monkeypatch.setattr(conn, "_xres_pid", lambda xid: 77 if xid < 9 else 78)
    assert conn.menu_open(77) is expected
