"""Windows facade, tracker and screen-lock check, with fakes (no X server, no D-Bus)."""

import asyncio
import logging
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from dbus_fast import Message, MessageFlag, MessageType
from Xlib import X, Xatom
from Xlib import error as xerror
from Xlib.ext import res

from glasshand.errors import ErrorCode, GlasshandError
from glasshand.x11 import windows
from glasshand.x11.connection import Geometry, MonitorInfo, RawFrame, RawWindow, XConnection
from glasshand.x11.monitors import OFF_SCREEN, MonitorLayout
from glasshand.x11.windows import WindowSnapshot, WindowTracker, exe_of, frame_rect, screen_locked

LAYOUT = MonitorLayout.build(
    (MonitorInfo("DP-0", True, 0, 0, 1000, 800),), Geometry(0, 0, 1000, 800)
)


def bad(kind: Any) -> Exception:
    """An X error instance without parsing wire data."""
    error: Exception = kind.__new__(kind)
    return error


# -- fake X display for the facade ------------------------------------------------------


class FakeWindow:
    def __init__(self, display: "FakeDisplay", xid: int) -> None:
        self.display = display
        self.id = xid

    def __resource__(self) -> int:
        return self.id

    def __window__(self) -> int:
        return self.id

    def _check(self) -> None:
        if self.id in self.display.dead:
            raise bad(xerror.BadWindow)

    def get_geometry(self) -> SimpleNamespace:
        self._check()
        width, height, border = self.display.sizes.get(self.id, (300, 200, 0))
        return SimpleNamespace(width=width, height=height, border_width=border)

    def translate_coords(self, win: "FakeWindow", x: int, y: int) -> SimpleNamespace:
        win._check()
        return SimpleNamespace(x=50, y=60)

    def query_tree(self) -> SimpleNamespace:
        self._check()
        parent = self.display.parents.get(self.id, 1)
        if parent == 0:
            return SimpleNamespace(parent=0)  # python-xlib: plain X.NONE
        return SimpleNamespace(parent=FakeWindow(self.display, parent))

    def get_wm_class(self) -> tuple[str, str] | None:
        return self.display.wm_class

    def get_full_property(self, atom: int, prop_type: int) -> SimpleNamespace | None:
        self._check()
        value = self.display.props.get((self.id, atom))
        return None if value is None else SimpleNamespace(value=value)

    def send_event(self, event: Any, event_mask: int) -> None:
        self.display.sent.append((event, event_mask))


class FakeDisplay:
    def __init__(self) -> None:
        self.display = SimpleNamespace(
            info=SimpleNamespace(min_keycode=8, max_keycode=255),
            socket=SimpleNamespace(shutdown=lambda how: None),
        )
        self.dead: set[int] = set()
        self.parents: dict[int, int] = {}  # absent: a child of the root (id 1)
        self.sizes: dict[int, tuple[int, int, int]] = {}  # width, height, border
        self.wm_class: tuple[str, str] | None = ("gedit", "Gedit")
        self.props: dict[tuple[int, int], Any] = {}
        self.sent: list[tuple[Any, int]] = []
        self.extensions = {"X-Resource"}
        self.res_version = (1, 2)
        self.res_calls: list[Any] = []
        self.res_ids: list[Any] = []
        self.res_error: Exception | None = None
        self.synced = 0
        self.atoms: dict[str, int] = {}
        self.root = FakeWindow(self, 1)

    def screen(self) -> SimpleNamespace:
        return SimpleNamespace(root=self.root)

    def get_atom(self, name: str) -> int:
        return self.atoms.setdefault(name, 1000 + len(self.atoms))

    def set_prop(self, xid: int, name: str, value: Any) -> None:
        self.props[(xid, self.get_atom(name))] = value

    def create_resource_object(self, kind: str, xid: int) -> FakeWindow:
        assert kind == "window"
        return FakeWindow(self, xid)

    def has_extension(self, name: str) -> bool:
        return name in self.extensions

    def res_query_version(self) -> SimpleNamespace:
        self.res_calls.append("version")
        return SimpleNamespace(server_major=self.res_version[0], server_minor=self.res_version[1])

    def res_query_client_ids(self, specs: list[Any]) -> SimpleNamespace:
        self.res_calls.append(specs)
        if self.res_error is not None:
            raise self.res_error
        return SimpleNamespace(ids=self.res_ids)

    def sync(self) -> None:
        self.synced += 1


def pid_entry(pid: int, mask: int = res.LocalClientPIDMask) -> SimpleNamespace:
    return SimpleNamespace(spec=SimpleNamespace(mask=mask), value=[pid])


def make() -> tuple[XConnection, FakeDisplay]:
    fake = FakeDisplay()
    return XConnection(fake, 1.0), fake


def test_client_list_and_active_window() -> None:
    conn, fake = make()
    assert conn.client_list() == ()
    assert conn.active_window() is None
    fake.set_prop(1, "_NET_CLIENT_LIST", [10, 20])
    fake.set_prop(1, "_NET_ACTIVE_WINDOW", [20])
    assert conn.client_list() == (10, 20)
    assert conn.active_window() == 20
    fake.set_prop(1, "_NET_ACTIVE_WINDOW", [0])
    assert conn.active_window() is None


def test_client_list_stacking() -> None:
    conn, fake = make()
    assert conn.client_list_stacking() == ()
    fake.set_prop(1, "_NET_CLIENT_LIST_STACKING", [20, 10])
    assert conn.client_list_stacking() == (20, 10)


def test_window_facts_reads_class_pids_and_root_geometry() -> None:
    conn, fake = make()
    fake.set_prop(10, "_NET_WM_PID", [111])
    fake.res_ids = [pid_entry(222)]
    raw = conn.window_facts(10)
    assert raw == RawWindow(10, "gedit", "Gedit", 111, 222, Geometry(50, 60, 300, 200))
    assert fake.res_calls == ["version", [(10, res.LocalClientPIDMask)]]
    # The version check happens once.
    conn.window_facts(10)
    assert fake.res_calls.count("version") == 1


def test_window_facts_with_missing_properties() -> None:
    conn, fake = make()
    fake.wm_class = None
    fake.res_ids = [pid_entry(5, mask=1), SimpleNamespace(spec=SimpleNamespace(mask=2), value=[])]
    raw = conn.window_facts(10)
    assert raw is not None
    assert (raw.wm_instance, raw.wm_class, raw.net_wm_pid, raw.xres_pid) == ("", "", None, None)


# -- frames ----------------------------------------------------------------------------


def test_frame_facts_walks_up_to_the_child_of_the_root() -> None:
    conn, fake = make()
    fake.parents = {10: 5, 5: 1}  # client 10 inside frame 5
    fake.sizes = {5: (320, 230, 2)}
    fake.set_prop(10, "_NET_FRAME_EXTENTS", [4, 6, 24, 8])
    frame = conn.frame_facts(10)
    # translate_coords says 50,60 for everything; the border is added on every side.
    assert frame.top == Geometry(48, 58, 324, 234)
    assert frame.extents == (4, 6, 24, 8)


def test_frame_facts_reads_gtk_frame_extents() -> None:
    conn, fake = make()
    fake.set_prop(10, "_GTK_FRAME_EXTENTS", [26, 26, 23, 29])
    assert conn.frame_facts(10).gtk_extents == (26, 26, 23, 29)
    fake.set_prop(10, "_GTK_FRAME_EXTENTS", [1, 2])
    assert conn.frame_facts(10).gtk_extents is None


def test_frame_facts_without_window_manager_is_the_client_itself() -> None:
    conn, _ = make()
    assert conn.frame_facts(10) == RawFrame(Geometry(50, 60, 300, 200), None)


@pytest.mark.parametrize("value", [[1, 2, 3], [1, 2, 3, 4, 5]])
def test_frame_facts_ignores_malformed_extents(value: list[int]) -> None:
    conn, fake = make()
    fake.set_prop(10, "_NET_FRAME_EXTENTS", value)
    assert conn.frame_facts(10).extents is None


def test_frame_facts_gives_up_on_deep_or_detached_trees() -> None:
    conn, fake = make()
    fake.parents = {i: i + 1 for i in range(10, 30)}  # never reaches the root
    assert conn.frame_facts(10).top is None
    fake.parents = {10: 0}
    assert conn.frame_facts(10).top is None


@pytest.mark.parametrize("dead", [10, 5])
def test_frame_facts_survives_a_window_vanishing_mid_walk(dead: int) -> None:
    conn, fake = make()
    fake.parents = {10: 5}
    fake.dead.add(dead)
    assert conn.frame_facts(10) == RawFrame(None, None)


def test_frame_rect_is_never_smaller_than_the_client() -> None:
    client = Geometry(100, 100, 200, 100)
    assert frame_rect(client, RawFrame(None, None)) == client
    assert frame_rect(client, RawFrame(Geometry(120, 120, 10, 10), None)) == client
    assert frame_rect(client, RawFrame(None, (2, 3, 20, 4))) == Geometry(98, 80, 205, 124)


def test_frame_rect_takes_the_larger_of_top_level_and_extents() -> None:
    client = Geometry(100, 100, 200, 100)
    top = Geometry(90, 70, 230, 150)
    assert frame_rect(client, RawFrame(top, (2, 2, 10, 2))) == top
    assert frame_rect(client, RawFrame(top, (20, 2, 40, 2))) == Geometry(80, 60, 240, 160)


def test_window_facts_gone_window_is_none() -> None:
    conn, fake = make()
    fake.dead.add(10)
    assert conn.window_facts(10) is None


@pytest.mark.parametrize("variant", ["no_extension", "old_version"])
def test_xres_unavailable_gives_no_pid(variant: str) -> None:
    conn, fake = make()
    if variant == "no_extension":
        fake.extensions.clear()
    else:
        fake.res_version = (1, 1)
    raw = conn.window_facts(10)
    assert raw is not None
    assert raw.xres_pid is None
    assert all(call == "version" for call in fake.res_calls)


def test_xres_request_error_gives_no_pid() -> None:
    conn, fake = make()
    fake.res_error = bad(xerror.BadValue)
    raw = conn.window_facts(10)
    assert raw is not None
    assert raw.xres_pid is None


def test_window_title_prefers_net_wm_name() -> None:
    conn, fake = make()
    assert conn.window_title(10) is None
    fake.set_prop(10, "WM_NAME", b"old \xe9")
    assert conn.window_title(10) == "old é"
    fake.set_prop(10, "_NET_WM_NAME", "café".encode())
    assert conn.window_title(10) == "café"
    fake.set_prop(10, "_NET_WM_NAME", "plain")
    assert conn.window_title(10) == "plain"


def test_window_title_bad_utf8_or_gone_window_is_none() -> None:
    conn, fake = make()
    fake.set_prop(10, "_NET_WM_NAME", b"\xff\xfe")
    assert conn.window_title(10) is None
    fake.dead.add(11)
    assert conn.window_title(11) is None


def test_activate_window_sends_client_message_to_root() -> None:
    conn, fake = make()
    conn.activate_window(10)
    ((event, mask),) = fake.sent
    assert mask == X.SubstructureRedirectMask | X.SubstructureNotifyMask
    assert event.window.id == 10
    assert event.client_type == fake.get_atom("_NET_ACTIVE_WINDOW")
    assert event.data == (32, [2, X.CurrentTime, 0, 0, 0])
    assert fake.synced == 1


def test_atom_types_are_the_expected_ones() -> None:
    assert Xatom.CARDINAL == 6  # _NET_WM_PID is requested as CARDINAL


# -- tracker ---------------------------------------------------------------------------


class FakeConn:
    def __init__(self) -> None:
        self.xids: tuple[int, ...] = ()
        self.active: int | None = None
        self.raw: dict[int, RawWindow] = {}
        self.titles: dict[int, str] = {}
        self.frames: dict[int, RawFrame] = {}
        self.activated: list[int] = []

    def client_list(self) -> tuple[int, ...]:
        return self.xids

    def active_window(self) -> int | None:
        return self.active

    def window_facts(self, xid: int) -> RawWindow | None:
        return self.raw.get(xid)

    def window_title(self, xid: int) -> str | None:
        return self.titles.get(xid)

    def frame_facts(self, xid: int) -> RawFrame:
        return self.frames.get(xid, RawFrame(None, None))

    def activate_window(self, xid: int) -> None:
        self.activated.append(xid)


def raw(xid: int, geometry: Geometry, pid: int | None = None) -> RawWindow:
    return RawWindow(xid, "gedit", "Gedit", pid, pid, geometry)


def tracker() -> tuple[WindowTracker, FakeConn]:
    fake = FakeConn()
    return WindowTracker(fake), fake  # type: ignore[arg-type]


def test_snapshot_carries_the_frame_and_outer_falls_back_to_the_client() -> None:
    track, fake = tracker()
    client = Geometry(100, 100, 200, 200)
    fake.raw = {10: raw(10, client), 20: raw(20, client)}
    fake.frames = {10: RawFrame(Geometry(96, 70, 208, 234), (4, 4, 30, 4), (26, 26, 23, 29))}
    fake.xids = (10, 20)
    framed, bare = track.list_windows(LAYOUT)
    assert framed.geometry == client
    assert framed.frame == Geometry(96, 70, 208, 234)
    assert framed.outer == Geometry(96, 70, 208, 234)
    assert bare.frame == client
    assert (framed.gtk_extents, bare.gtk_extents) == ((26, 26, 23, 29), None)
    assert WindowSnapshot("w9", 9, framed.info, client, "m1", False).outer == client


def test_rects_include_the_decorated_client_without_the_shadow() -> None:
    # mutter's frame window (X's top level) has an invisible shadow around the title bar.
    track, fake = tracker()
    client = Geometry(17, 260, 420, 600)
    fake.raw = {10: raw(10, client)}
    fake.frames = {10: RawFrame(Geometry(3, 211, 448, 666), (0, 0, 37, 0))}
    fake.xids = (10,)
    (window,) = track.list_windows(LAYOUT)
    decorated = Geometry(17, 223, 420, 637)
    assert window.rects == (client, Geometry(3, 211, 448, 666), decorated)
    assert WindowSnapshot("w9", 9, window.info, client, "m1", False).rects == (client, client)


def test_ids_are_stable_and_never_reused() -> None:
    track, fake = tracker()
    inside = Geometry(100, 100, 200, 200)
    fake.raw = {10: raw(10, inside), 20: raw(20, inside), 30: raw(30, inside)}
    fake.xids = (10, 20)
    assert [w.id for w in track.list_windows(LAYOUT)] == ["w1", "w2"]
    fake.xids = (20, 30)
    assert [(w.id, w.xid) for w in track.list_windows(LAYOUT)] == [("w2", 20), ("w3", 30)]
    with pytest.raises(GlasshandError) as err:
        track.xid_of("w1")
    assert err.value.code is ErrorCode.STALE_ID
    fake.xids = (10,)
    assert track.list_windows(LAYOUT)[0].id == "w4"


def test_listing_marks_active_monitor_and_info() -> None:
    track, fake = tracker()
    me = os.getpid()
    fake.raw = {
        10: raw(10, Geometry(100, 100, 200, 200), me),
        20: raw(20, Geometry(2000, 100, 100, 100)),
        99: raw(99, Geometry(0, 0, 10, 10)),
    }
    fake.xids = (10, 20, 77)  # 77 vanished between the two reads
    fake.active = 10
    first, second = track.list_windows(LAYOUT)
    assert (first.active, first.monitor, second.active, second.monitor) == (
        True,
        "m1",
        False,
        OFF_SCREEN,
    )
    assert first.info.exe == exe_of(me)
    assert first.info.exe is not None
    assert (first.info.xres_pid, first.info.net_wm_pid) == (me, me)
    assert second.info.exe is None
    assert first.geometry == Geometry(100, 100, 200, 200)


def test_active_window_and_titles_and_activate() -> None:
    track, fake = tracker()
    assert track.active_window(LAYOUT) is None
    fake.raw = {10: raw(10, Geometry(0, 0, 100, 100))}
    fake.xids = (10,)
    fake.titles = {10: "notes.txt"}
    fake.active = 11  # active but not readable (gone)
    assert track.active_window(LAYOUT) is None
    fake.active = 10
    (listed,) = track.list_windows(LAYOUT)
    active = track.active_window(LAYOUT)
    assert active == listed
    assert active is not None
    assert track.title_of(active) == "notes.txt"
    track.activate(active.id)
    assert fake.activated == [10]
    with pytest.raises(GlasshandError):
        track.activate("w9")


def test_exe_of(tmp_path: Path) -> None:
    assert exe_of(None) is None
    assert exe_of(0) is None
    assert exe_of(2**22 + 12345) is None
    assert exe_of(os.getpid()) == str(Path(os.readlink(f"/proc/{os.getpid()}/exe")))


# -- screen lock -----------------------------------------------------------------------


CALL = Message(destination="a.b", path="/a", interface="a.b", member="C", serial=1)


def reply(*, error: str | None = None, body: list[Any] | None = None) -> Message:
    if error is not None:
        return Message.new_error(CALL, error, "x")
    return Message.new_method_return(CALL, "b", body or [])


@pytest.fixture(autouse=True)
def reset_log_state() -> None:
    windows._state["absent_logged"] = False


def run_with(monkeypatch: pytest.MonkeyPatch, outcome: Message | Exception) -> bool:
    async def fake_ask() -> Message:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(windows, "_ask_screensaver", fake_ask)
    return asyncio.run(screen_locked())


def test_locked_true_false(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run_with(monkeypatch, reply(body=[True])) is True
    assert run_with(monkeypatch, reply(body=[False])) is False


@pytest.mark.parametrize("body", [[], ["yes"], [1]])
def test_odd_replies_fail_closed(monkeypatch: pytest.MonkeyPatch, body: list[Any]) -> None:
    assert run_with(monkeypatch, reply(body=body)) is True


def test_other_message_type_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    signal = Message(
        message_type=MessageType.SIGNAL, path="/a", interface="a.b", member="C", signature=""
    )
    assert run_with(monkeypatch, signal) is True


@pytest.mark.parametrize(
    "name",
    ["org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner"],
)
def test_absent_service_is_unlocked_and_logged_once(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, name: str
) -> None:
    with caplog.at_level(logging.INFO, logger=windows.__name__):
        assert run_with(monkeypatch, reply(error=name)) is False
        assert run_with(monkeypatch, reply(error=name)) is False
    assert len([r for r in caplog.records if "not on the session bus" in r.message]) == 1


def test_other_error_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run_with(monkeypatch, reply(error="org.freedesktop.DBus.Error.NoReply")) is True


def test_exception_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert run_with(monkeypatch, OSError("no bus")) is True


def test_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    async def hang() -> Message:
        await asyncio.sleep(10)
        raise AssertionError

    monkeypatch.setattr(windows, "_ask_screensaver", hang)
    monkeypatch.setattr(windows, "SCREENSAVER_TIMEOUT_S", 0.05)
    assert asyncio.run(screen_locked()) is True


def test_ask_screensaver_uses_session_bus_and_disconnects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    class FakeBus:
        def __init__(self, bus_type: Any) -> None:
            seen["bus_type"] = bus_type

        async def connect(self) -> "FakeBus":
            return self

        async def call(self, message: Message) -> Message:
            seen["call"] = (message.destination, message.path, message.interface, message.member)
            seen["flags"] = message.flags
            return reply(body=[True])

        def disconnect(self) -> None:
            seen["disconnected"] = True

    monkeypatch.setattr(windows, "MessageBus", FakeBus)
    assert asyncio.run(windows._ask_screensaver()).body == [True]
    assert seen["flags"] & MessageFlag.NO_AUTOSTART
    assert seen["call"] == (
        "org.gnome.ScreenSaver",
        "/org/gnome/ScreenSaver",
        "org.gnome.ScreenSaver",
        "GetActive",
    )
    assert seen["disconnected"] is True
