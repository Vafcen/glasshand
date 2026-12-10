"""The AT-SPI tree reader against a fake bus (never a real D-Bus connection)."""

import asyncio
import functools
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

import pytest
from dbus_fast import Variant

from glasshand.a11y import tree as tree_module
from glasshand.a11y.bus import AppRef
from glasshand.a11y.tree import (
    MAX_VALUE_CHARS,
    A11yNode,
    A11yTree,
    _enrich,
    _Raw,
    _Reader,
    read_tree,
)
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import WindowInfo
from glasshand.x11.connection import Geometry
from glasshand.x11.windows import WindowSnapshot


def sync[**P](test: Callable[P, Coroutine[Any, Any, None]]) -> Callable[P, None]:
    """Run an async test body to completion (the project has no async pytest plugin)."""

    @functools.wraps(test)
    def run(*args: P.args, **kwargs: P.kwargs) -> None:
        asyncio.run(test(*args, **kwargs))

    return run


BUS = ":1.7"
ROOT = "/org/a11y/atspi/accessible/root"
PID = 4242
GEOMETRY = Geometry(100, 50, 420, 600)


def role_number(name: str) -> int:
    return tree_module._ROLE_NAMES.index(name)


def state_words(names: set[str]) -> list[int]:
    words = [0, 0]
    for name in names:
        number = tree_module._STATE_NAMES.index(name)
        words[number // 32] |= 1 << (number % 32)
    return words


@dataclass
class FNode:
    role: str
    name: str = ""
    desc: str = ""
    states: set[str] = field(default_factory=lambda: {"showing", "enabled"})
    ifaces: tuple[str, ...] = ("Accessible",)
    children: list[str] = field(default_factory=list)
    extents: tuple[int, int, int, int] = (0, 0, 10, 10)
    text: str = ""
    value: float = 0.0
    labels: tuple[str, ...] = ()


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeBus:
    """A fake application on a fake AT-SPI bus; every call is recorded."""

    def __init__(self, nodes: dict[str, FNode], *, cache: bool = True) -> None:
        self.nodes = nodes
        self.cache = cache
        self.apps = [AppRef(BUS, ROOT)]
        self.pids: dict[str, int] = {BUS: PID}
        self.calls: list[tuple[str, str, str, str]] = []
        self.fail: dict[tuple[str, str], Exception] = {}
        self.hang: set[str] = set()
        self.hang_apps = False
        self.clock: Clock | None = None
        self.step = 0.0
        self.cache_override: list[Any] | None = None
        self.replies: dict[tuple[str, str], list[Any]] = {}

    def members(self, member: str) -> list[tuple[str, str, str, str]]:
        return [c for c in self.calls if c[3] == member]

    async def applications(self) -> list[AppRef]:
        if self.hang_apps:
            await asyncio.sleep(10)
        return self.apps

    async def call(  # noqa: PLR0913, PLR0917
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        self.calls.append((dest, path, iface, member))
        if self.clock is not None:
            self.clock.now += self.step
        if member in self.hang:
            await asyncio.sleep(10)
        if (path, member) in self.fail:
            raise self.fail[(path, member)]
        if (path, member) in self.replies:
            return self.replies[(path, member)]
        return self.dispatch(dest, path, iface, member, body or [])

    def dispatch(  # noqa: PLR0911, PLR0912
        self, dest: str, path: str, iface: str, member: str, body: list[Any]
    ) -> list[Any]:
        if member == "GetConnectionUnixProcessID":
            return [self.pids[body[0]]]
        if member == "GetItems":
            if not self.cache:
                raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "no cache")
            return [self.cache_override if self.cache_override is not None else self.items()]
        if path == ROOT:
            if member == "GetChildren":
                return [[(dest, "/f")] if "/f" in self.nodes else []]
            if member == "Get":
                return [Variant("s", "app")]
        node = self.nodes.get(path)
        if node is None:
            raise GlasshandError(ErrorCode.STALE_ID, "gone")
        if member == "GetRole":
            return [role_number(node.role) if node.role in tree_module._ROLE_NAMES else 9999]
        if member == "GetState":
            return [state_words(node.states)]
        if member == "GetInterfaces":
            return [[f"org.a11y.atspi.{name}" for name in node.ifaces]]
        if member == "GetChildren":
            return [[(dest, child) for child in node.children]]
        if member == "GetAll":
            return [
                {
                    "Name": Variant("s", node.name),
                    "Description": Variant("s", node.desc),
                    "ChildCount": Variant("i", len(node.children)),
                }
            ]
        if member == "Get" and body[1] == "Name":
            return [Variant("s", node.name)]
        if member == "Get" and body[1] == "CurrentValue":
            return [Variant("d", node.value)]
        if member == "GetRelationSet":
            return [[[2, [[dest, label] for label in node.labels]]] if node.labels else []]
        if member == "GetText":
            return [node.text]
        if member == "GetExtents":
            return [list(node.extents)]
        raise AssertionError(f"unexpected call {member}")

    def items(self) -> list[Any]:
        parents = {child: path for path, node in self.nodes.items() for child in node.children}
        out = []
        for path, node in self.nodes.items():
            parent = parents.get(path, ROOT)
            siblings = self.nodes[parent].children if parent in self.nodes else [path]
            out.append(
                [
                    (BUS, path),
                    (BUS, ROOT),
                    (BUS, parent),
                    siblings.index(path),
                    len(node.children),
                    [f"org.a11y.atspi.{name}" for name in node.ifaces],
                    node.name,
                    role_number(node.role),
                    node.desc,
                    state_words(node.states),
                ]
            )
        return out


def keylog() -> dict[str, FNode]:
    """A small keylog-like window: entry, password entry, button, slider, hidden panel."""
    entry_states = {"showing", "enabled", "editable", "focused"}
    return {
        "/f": FNode(
            "frame",
            "Keylog",
            children=["/p", "/h"],
            extents=(100, 50, 420, 600),
            ifaces=("Accessible", "Component"),
        ),
        "/p": FNode("panel", children=["/name", "/pw", "/btn", "/slider", "/lbl"]),
        "/h": FNode("panel", states={"enabled"}, children=["/hk"]),
        "/hk": FNode("label", "Hidden kid"),
        "/name": FNode(
            "text",
            "Name",
            states=entry_states,
            ifaces=("Accessible", "Text", "Component"),
            text="alice",
            extents=(110, 60, 200, 30),
        ),
        "/pw": FNode(
            "password text",
            "Password",
            states={"showing", "enabled", "editable"},
            ifaces=("Accessible", "Text", "Component"),
            text="hunter2",
        ),
        "/btn": FNode(
            "push button",
            "Save",
            desc="saves",
            states={"showing"},
            ifaces=("Accessible", "Component"),
        ),
        "/slider": FNode(
            "slider",
            "Volume",
            states={"showing", "focused"},
            ifaces=("Accessible", "Value", "Component"),
            value=0.5,
        ),
        "/lbl": FNode("label", "Plain"),
    }


def window(
    xid: int = 77,
    geometry: Geometry = GEOMETRY,
    pid: int | None = PID,
    frame: Geometry | None = None,
    gtk_extents: tuple[int, int, int, int] | None = None,
) -> WindowSnapshot:
    info = WindowInfo("keylog", "Keylog", "/usr/bin/python3", pid, pid)
    return WindowSnapshot("w1", xid, info, geometry, "m1", True, frame, gtk_extents)


def read(bus: FakeBus, win: WindowSnapshot | None = None, **kwargs: Any) -> A11yTree:
    return asyncio.run(read_tree(bus, win or window(), **kwargs))


def find(node: A11yNode, name: str) -> A11yNode:
    if node.name == name:
        return node
    for child in node.children:
        try:
            return find(child, name)
        except LookupError:
            continue
    raise LookupError(name)


def walk(node: A11yNode) -> list[A11yNode]:
    return [node, *(n for child in node.children for n in walk(child))]


def names(node: A11yNode) -> list[str]:
    return [node.name, *(n for child in node.children for n in names(child))]


def err(code: ErrorCode) -> GlasshandError:
    return GlasshandError(code, "boom")


# ---- full reads ------------------------------------------------------------------------------


@pytest.mark.parametrize("cache", [True, False], ids=["cache", "walk"])
def test_full_read(cache: bool) -> None:
    bus = FakeBus(keylog(), cache=cache)
    result = read(bus)
    assert not result.partial
    assert result.window_xid == 77
    assert result.app == (BUS, ROOT)
    root = result.root
    assert root is not None
    assert root.ref == (BUS, "/f")
    assert root.role == "frame"
    assert root.extents == (100, 50, 420, 600)
    assert result.node_count == 8  # the hidden panel's child is not read
    assert "Hidden kid" not in names(root)
    hidden = root.children[1]
    assert hidden.children == () and hidden.child_count == 1
    entry = find(root, "Name")
    assert (entry.value, entry.role, entry.extents) == ("alice", "text", (110, 60, 200, 30))
    assert "editable" in entry.states and "Text" in entry.interfaces
    assert find(root, "Volume").value == "0.5"
    assert find(root, "Save").description == "saves"
    assert find(root, "Save").value is None
    assert find(root, "Plain").extents is None  # no Component interface
    assert find(root, "Password").value is None


@pytest.mark.parametrize("cache", [True, False], ids=["cache", "walk"])
def test_password_text_is_never_requested(cache: bool) -> None:
    bus = FakeBus(keylog(), cache=cache)
    read(bus)
    text_calls = bus.members("GetText")
    assert text_calls == [(BUS, "/name", "org.a11y.atspi.Text", "GetText")]
    assert all(c[1] != "/pw" for c in text_calls)
    assert not any(c[1] == "/pw" and c[2] in tree_module._TEXT for c in bus.calls)


def test_cache_and_walk_agree_and_use_few_calls() -> None:
    cached, walked = FakeBus(keylog()), FakeBus(keylog(), cache=False)
    assert read(cached).root == read(walked).root
    assert len(cached.members("GetItems")) == 1
    assert not cached.members("GetAll")
    assert walked.members("GetAll")


def test_value_is_truncated() -> None:
    nodes = keylog()
    nodes["/name"].text = "x" * 500
    bus = FakeBus(nodes)
    entry = find(read(bus).root or pytest.fail("no root"), "Name")
    assert entry.value == "x" * MAX_VALUE_CHARS


def test_nodes_without_name_properties_get_empty_strings() -> None:
    bus = FakeBus(keylog(), cache=False)
    bus.replies[("/lbl", "GetAll")] = [{"Name": Variant("i", 3), "ChildCount": Variant("b", True)}]
    root = read(bus).root or pytest.fail("no root")
    plain = next(c for c in root.children[0].children if c.role == "label")
    assert (plain.name, plain.description, plain.child_count) == ("", "", 0)


# ---- cap ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("cache", [True, False], ids=["cache", "walk"])
def test_node_cap_gives_partial(cache: bool) -> None:
    bus = FakeBus(keylog(), cache=cache)
    result = read(bus, max_nodes=3)
    assert result.partial
    assert result.node_count == 3
    assert result.root is not None
    assert [c.name for c in result.root.children] == ["", ""]
    assert result.root.children[0].children == ()  # cut at the cap, count kept
    assert result.root.children[0].child_count == 5


def test_exactly_at_cap_is_not_partial() -> None:
    assert not read(FakeBus(keylog()), max_nodes=8).partial
    assert not read(FakeBus(keylog(), cache=False), max_nodes=8).partial


def test_cap_below_one_still_reads_the_frame() -> None:
    result = read(FakeBus(keylog()), max_nodes=0)
    assert result.node_count == 1 and result.partial


# ---- budget ------------------------------------------------------------------------------------


@pytest.mark.parametrize("cache", [True, False], ids=["cache", "walk"])
@pytest.mark.parametrize("step", [0.5, 1.0, 2.0])
def test_total_budget_gives_partial(cache: bool, step: float) -> None:
    bus = FakeBus(keylog(), cache=cache)
    clock = Clock()
    bus.clock, bus.step = clock, step
    result = read(bus, view_timeout_s=5.0, clock=clock)
    assert result.partial
    # at most the budget's worth of calls started, plus those already in flight
    assert len(bus.calls) <= 5.0 / step + 16


def test_budget_spent_during_frame_lookup_gives_empty_partial() -> None:
    bus = FakeBus(keylog())
    clock = Clock()
    bus.clock, bus.step = clock, 1.0
    result = read(bus, view_timeout_s=3.5, clock=clock)  # pid, GetChildren, then probes run dry
    assert result.root is None and result.partial and result.node_count == 0
    assert result.app == (BUS, ROOT)


def test_frozen_app_gives_partial_within_budget() -> None:
    bus = FakeBus(keylog())
    bus.hang = {"GetChildren"}
    result = read(bus, view_timeout_s=0.2)
    assert result.root is None and result.partial


def test_timeout_error_from_the_bus_stops_the_read() -> None:
    bus = FakeBus(keylog(), cache=False)
    bus.fail[("/btn", "GetRole")] = err(ErrorCode.TIMEOUT)
    result = read(bus)
    assert result.partial and result.root is not None
    assert result.node_count < 8


def test_timeout_in_cache_read_falls_back_then_stops() -> None:
    bus = FakeBus(keylog())
    bus.fail[(ROOT, "GetItems")] = err(ErrorCode.TIMEOUT)
    bus.fail[("/org/a11y/atspi/cache", "GetItems")] = err(ErrorCode.TIMEOUT)
    result = read(bus)
    assert result.partial and result.node_count <= 1


def test_enrichment_running_out_of_budget_is_partial() -> None:
    bus = FakeBus(keylog())
    bus.fail[("/name", "GetText")] = err(ErrorCode.TIMEOUT)
    result = read(bus)
    assert result.partial
    assert find(result.root or pytest.fail("no root"), "Name").value is None


# ---- window matching ---------------------------------------------------------------------------


def test_no_pid_is_unavailable() -> None:
    with pytest.raises(GlasshandError) as exc:
        read(FakeBus(keylog()), window(pid=None))
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_pid_not_on_the_bus_is_unavailable() -> None:
    with pytest.raises(GlasshandError) as exc:
        read(FakeBus(keylog()), window(pid=1))
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_other_apps_and_failing_pid_lookups_are_skipped() -> None:
    bus = FakeBus(keylog())
    bus.apps = [AppRef(":1.1", ROOT), AppRef(":1.2", ROOT), AppRef(BUS, ROOT)]
    bus.pids[":1.1"] = 9
    bus.pids[":1.2"] = 10
    bus.fail[("/org/freedesktop/DBus", "GetConnectionUnixProcessID")] = err(ErrorCode.STALE_ID)
    with pytest.raises(GlasshandError):
        read(bus)
    del bus.fail[("/org/freedesktop/DBus", "GetConnectionUnixProcessID")]
    assert read(bus).app == (BUS, ROOT)


def test_empty_pid_reply_does_not_match() -> None:
    bus = FakeBus(keylog())
    bus.replies[("/org/freedesktop/DBus", "GetConnectionUnixProcessID")] = []
    with pytest.raises(GlasshandError) as exc:
        read(bus)
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_listing_applications_timeout_is_timeout() -> None:
    bus = FakeBus(keylog())
    bus.hang_apps = True
    with pytest.raises(GlasshandError) as exc:
        read(bus, view_timeout_s=0.1)
    assert exc.value.code is ErrorCode.TIMEOUT


def test_budget_spent_before_the_app_is_known_is_timeout() -> None:
    bus = FakeBus(keylog())
    clock = Clock()
    bus.clock, bus.step = clock, 0.0
    original = bus.applications

    async def slow_listing() -> list[AppRef]:
        clock.now += 10
        return await original()

    bus.applications = slow_listing  # type: ignore[method-assign]
    with pytest.raises(GlasshandError) as exc:
        read(bus, clock=clock)
    assert exc.value.code is ErrorCode.TIMEOUT


def test_app_without_frames_is_unavailable() -> None:
    bus = FakeBus(keylog())
    bus.fail[(ROOT, "GetChildren")] = err(ErrorCode.STALE_ID)
    with pytest.raises(GlasshandError) as exc:
        read(bus)
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_two_frames_none_matching_is_unavailable() -> None:
    with pytest.raises(GlasshandError) as exc:
        read(two_frames(), window(geometry=Geometry(0, 0, 999, 999)))
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_the_only_frame_is_accepted_even_when_extents_disagree() -> None:
    result = read(FakeBus(keylog()), window(geometry=Geometry(0, 0, 999, 999)))
    assert (result.root or pytest.fail("no root")).ref == (BUS, "/f")


def test_the_only_frame_is_accepted_when_its_extents_are_unreadable() -> None:
    bus = FakeBus(keylog())
    bus.fail[("/f", "GetExtents")] = err(ErrorCode.STALE_ID)
    assert read(bus).root is not None


def test_gtk_shadow_margins_are_subtracted_before_comparing() -> None:
    nodes = keylog()
    nodes["/g"] = FNode("dialog", "Other", extents=(0, 0, 50, 50), ifaces=("Component",))
    nodes["/f"].extents = (126, 73, 368, 548)  # 26/26/23/29 margins removed from 420x600
    bus = FakeBus(nodes)
    bus.replies[(ROOT, "GetChildren")] = [[(BUS, "/g"), (BUS, "/f")]]
    with pytest.raises(GlasshandError):  # without the margins nothing matches: two frames
        read(bus)
    margins = (26, 26, 23, 29)
    assert (read(bus, window(gtk_extents=margins)).root or pytest.fail("no root")).ref == (
        BUS,
        "/f",
    )


def test_geometry_within_a_few_pixels_matches() -> None:
    assert read(FakeBus(keylog()), window(geometry=Geometry(103, 48, 423, 598))).root is not None


def test_decorated_frame_rectangle_also_matches() -> None:
    win = window(geometry=Geometry(110, 80, 400, 560), frame=Geometry(100, 50, 420, 600))
    assert read(FakeBus(keylog()), win).root is not None


def test_size_only_match_when_position_is_relative() -> None:
    nodes = keylog()
    nodes["/f"].extents = (0, 0, 420, 600)
    assert read(FakeBus(nodes)).root is not None


def test_gtk4_application_window_role_is_a_frame() -> None:
    """GTK4 exposes GtkApplicationWindow with the ``application`` role, window-relative."""
    nodes = keylog()
    nodes["/f"].role = "application"
    nodes["/f"].extents = (0, 0, 420, 600)
    nodes["/g"] = FNode("dialog", "Other", extents=(0, 0, 50, 50), ifaces=("Component",))
    bus = FakeBus(nodes)
    bus.replies[(ROOT, "GetChildren")] = [[(BUS, "/g"), (BUS, "/f")]]
    root = read(bus).root or pytest.fail("no root")
    assert (root.ref, root.role) == ((BUS, "/f"), "application")


def two_frames(extra_title: str = "Second") -> FakeBus:
    nodes = keylog()
    nodes["/g"] = FNode("dialog", extra_title, extents=(100, 50, 420, 600), ifaces=("Component",))
    bus = FakeBus(nodes)
    bus.replies[(ROOT, "GetChildren")] = [[(BUS, "/f"), (BUS, "/g")]]
    return bus


def test_title_breaks_a_tie() -> None:
    bus = two_frames()
    assert (read(bus, title="Second").root or pytest.fail("no root")).ref == (BUS, "/g")
    assert (read(bus, title="Keylog").root or pytest.fail("no root")).ref == (BUS, "/f")


def test_unbroken_tie_is_unavailable() -> None:
    for title in (None, "Neither"):
        with pytest.raises(GlasshandError) as exc:
            read(two_frames(), title=title)
        assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE


def test_position_wins_over_size_only_and_name_errors_are_ignored() -> None:
    bus = two_frames()
    bus.nodes["/g"].extents = (900, 900, 420, 600)
    assert (read(bus).root or pytest.fail("no root")).ref == (BUS, "/f")
    bus = two_frames()
    bus.fail[("/g", "Get")] = err(ErrorCode.STALE_ID)
    bus.fail[("/f", "Get")] = err(ErrorCode.STALE_ID)
    with pytest.raises(GlasshandError):
        read(bus, title="Keylog")


def test_non_frames_foreign_buses_and_broken_probes_are_ignored() -> None:
    nodes = keylog()
    nodes["/menu"] = FNode("menu", extents=(100, 50, 420, 600), ifaces=("Component",))
    nodes["/bad"] = FNode("frame", extents=(100, 50, 420, 600), ifaces=("Component",))
    nodes["/odd"] = FNode("frame", extents=(100, 50, 420, 600), ifaces=("Component",))
    bus = FakeBus(nodes)
    bus.replies[(ROOT, "GetChildren")] = [
        [(BUS, "/menu"), (":9.9", "/x"), (BUS, "/bad"), (BUS, "/odd"), (BUS, "/f"), 5]
    ]
    bus.fail[("/bad", "GetExtents")] = err(ErrorCode.STALE_ID)
    bus.replies[("/odd", "GetExtents")] = [[1, 2, 3]]
    assert (read(bus).root or pytest.fail("no root")).ref == (BUS, "/f")
    assert not [c for c in bus.calls if c[0] == ":9.9"]


def test_malformed_children_reply_is_no_frame() -> None:
    bus = FakeBus(keylog())
    for reply in ([], ["x"]):
        bus.replies[(ROOT, "GetChildren")] = reply
        with pytest.raises(GlasshandError):
            read(bus)


# ---- malformed cache and walk edge cases -------------------------------------------------------


def good_item(path: str = "/f", parent: str = ROOT) -> list[Any]:
    return [(BUS, path), (BUS, ROOT), (BUS, parent), 0, 0, [], "n", 23, "d", [0, 0]]


@pytest.mark.parametrize(
    "items",
    [
        [],
        "nope",
        [good_item(), ["short"]],
        [good_item(), [None, None, None, 0, 0, [], "n", 23, "d", [0, 0]]],
        [good_item(), [(":9.9", "/z"), (BUS, ROOT), (BUS, ROOT), 0, 0, [], "n", 23, "d", [0, 0]]],
        [good_item(), [(BUS, "/z"), (BUS, ROOT), (BUS, ROOT), "0", 0, [], "n", 23, "d", [0, 0]]],
        [good_item(), [(BUS, "/z"), (BUS, ROOT), (BUS, ROOT), 0, 0, [], 5, 23, "d", [0, 0]]],
        [good_item(), [(BUS, "/z"), (BUS, ROOT), (BUS, ROOT), 0, 0, [], "n", 23, "d", 5]],
        [good_item("/other")],  # the frame is not in the cache
    ],
)
def test_bad_cache_falls_back_to_the_walk(items: Any) -> None:
    bus = FakeBus(keylog())
    bus.cache_override = items if isinstance(items, list) else None
    if items == "nope":
        bus.replies[("/org/a11y/atspi/cache", "GetItems")] = ["nope"]
    result = read(bus)
    assert not result.partial and result.node_count == 8
    assert bus.members("GetAll")


def test_empty_cache_reply_falls_back() -> None:
    bus = FakeBus(keylog())
    bus.replies[("/org/a11y/atspi/cache", "GetItems")] = []
    assert bus.members("GetAll") == [] and read(bus).node_count == 8


def test_lazily_filled_cache_falls_back_to_the_walk() -> None:
    """GTK4 caches objects only once exported: a panel with 5 children may list just one."""
    bus = FakeBus(keylog())
    bus.cache_override = [item for item in bus.items() if item[0][1] not in {"/pw", "/btn"}]
    root = read(bus).root or pytest.fail("no root")
    assert bus.members("GetAll")  # the walk ran
    assert find(root, "Password").role == "password text"
    assert not any(c[1] == "/pw" and c[3] == "GetText" for c in bus.calls)


def test_cache_missing_a_listed_child_falls_back_to_the_walk() -> None:
    bus = FakeBus(keylog())
    items = bus.items()
    for item in items:
        if item[0][1] == "/pw":
            item[2] = (BUS, "/elsewhere")  # still counted by /p, but not under it
    bus.cache_override = items
    assert read(bus).node_count == 8
    assert bus.members("GetAll")


@pytest.mark.parametrize("cache", [True, False], ids=["cache", "walk"])
@pytest.mark.parametrize(("field", "label"), [("name", "Password"), ("desc", "Your PIN code")])
def test_a_secret_label_blocks_text_reads_even_without_the_password_role(
    cache: bool, field: str, label: str
) -> None:
    """GTK4 exposed its PasswordEntry as a plain text box named "Password"."""
    nodes = keylog()
    nodes["/pw"].role = "text"
    setattr(nodes["/pw"], field, label)
    nodes["/pw"].states = {"showing", "enabled", "editable", "focused"}
    bus = FakeBus(nodes, cache=cache)
    root = read(bus).root or pytest.fail("no root")
    assert not any(c[1] == "/pw" and c[3] in {"GetText", "Get"} for c in bus.calls)
    pw = next(n for n in walk(root) if n.ref == (BUS, "/pw"))
    assert pw.value is None


@pytest.mark.parametrize("reply", [[], ["frame"]])
def test_odd_role_replies_are_unknown(reply: list[Any]) -> None:
    bus = FakeBus(keylog(), cache=False)
    bus.replies[("/btn", "GetRole")] = reply
    root = read(bus).root or pytest.fail("no root")
    assert next(n for n in walk(root) if n.ref == (BUS, "/btn")).role == "unknown"


def test_unknown_role_numbers_are_unknown() -> None:
    bus = FakeBus(keylog())
    items = bus.items()
    items[2][7] = 9999
    bus.cache_override = items
    root = read(bus).root or pytest.fail("no root")
    assert "unknown" in {n.role for n in (root.children[0], root.children[1])} | {
        c.role for c in root.children[0].children
    } | {c.role for c in root.children[1].children}


def test_unknown_state_bits_are_ignored() -> None:
    assert tree_module._decode_states([0, 1 << 31]) == frozenset()


def test_walk_survives_cycles_gone_nodes_and_malformed_replies() -> None:
    nodes = keylog()
    nodes["/p"].children.append("/f")  # a cycle back to the frame
    nodes["/p"].children.append("/missing")  # a child that vanished
    nodes["/lbl"].children.append("/btn")  # a second parent
    bus = FakeBus(nodes, cache=False)
    bus.replies[("/btn", "GetState")] = []  # malformed
    result = read(bus)
    assert not result.partial
    root = result.root or pytest.fail("no root")
    assert "Save" not in names(root)
    assert "Name" in names(root)


def test_walk_mid_level_budget_keeps_what_was_read() -> None:
    bus = FakeBus(keylog(), cache=False)
    bus.fail[("/pw", "GetAll")] = err(ErrorCode.TIMEOUT)
    result = read(bus)
    assert result.partial and result.root is not None


def test_cross_bus_children_are_never_followed() -> None:
    bus = FakeBus(keylog(), cache=False)
    bus.replies[("/p", "GetChildren")] = [[(":1.99", "/org/a11y/atspi/accessible/root")]]
    result = read(bus)
    assert not [c for c in bus.calls if c[0] == ":1.99"]
    assert result.node_count == 3  # frame, panel, hidden panel


# ---- enrichment, direct --------------------------------------------------------------------------


def raw(role: str = "text", states: set[str] | None = None, ifaces: set[str] | None = None) -> _Raw:
    return _Raw(
        (BUS, "/n"),
        role,
        "n",
        "",
        frozenset(states if states is not None else {"showing", "editable"}),
        frozenset(ifaces if ifaces is not None else {"Text", "Component"}),
        0,
    )


def enrich(bus: FakeBus, node: _Raw) -> _Raw:
    async def run() -> None:
        reader = _Reader(bus, 1e9, lambda: 0.0)
        await _enrich(reader, node)

    asyncio.run(run())
    return node


def test_password_state_blocks_text_even_when_the_role_is_not_password() -> None:
    bus = FakeBus({"/n": FNode("text", text="secret")})
    node = enrich(bus, raw(states={"showing", "editable", "password text"}))
    assert node.value is None
    assert not bus.members("GetText")


def test_enrich_skips_hidden_and_passive_nodes() -> None:
    bus = FakeBus({"/n": FNode("text", text="t")})
    enrich(bus, raw(states={"editable"}))
    enrich(bus, raw(states={"showing"}))
    assert not bus.members("GetText")


def test_enrich_survives_call_errors_and_missing_interfaces() -> None:
    bus = FakeBus({"/n": FNode("text", text="t")})
    bus.fail[("/n", "GetExtents")] = err(ErrorCode.STALE_ID)
    bus.fail[("/n", "GetText")] = err(ErrorCode.STALE_ID)
    node = enrich(bus, raw())
    assert node.extents is None and node.value is None
    plain = enrich(bus, raw(ifaces=set()))
    assert plain.value is None


def test_enrich_reads_a_value_without_variant_wrapping() -> None:
    bus = FakeBus({"/n": FNode("slider")})
    bus.replies[("/n", "Get")] = [0.25]
    assert enrich(bus, raw("slider", {"showing", "focused"}, {"Value"})).value == "0.25"
    bus.replies[("/n", "Get")] = []
    assert enrich(bus, raw("slider", {"showing", "focused"}, {"Value"})).value is None


def test_helpers_tolerate_odd_values() -> None:
    assert tree_module._text([]) == ""
    assert tree_module._text([5]) == ""
    assert tree_module._short_interfaces(["org.a11y.atspi.Text", 3]) == frozenset({"Text"})
    assert tree_module._same_bus_refs([], BUS) == []
    assert tree_module._prop_int({"ChildCount": Variant("i", 4)}, "ChildCount") == 4


def test_a_child_whose_role_cannot_be_read_is_not_a_frame() -> None:
    bus = two_frames()
    bus.fail[("/g", "GetRole")] = err(ErrorCode.STALE_ID)
    assert (read(bus).root or pytest.fail("no root")).ref == (BUS, "/f")


# ---- labelled-by ---------------------------------------------------------------------------------


def labelled(text: str) -> FakeBus:
    return FakeBus({"/n": FNode("text", text="t", labels=("/l",)), "/l": FNode("label", text)})


def test_an_unnamed_field_takes_the_name_of_its_label() -> None:
    node = raw()
    node.name = ""
    assert enrich(labelled("Full name"), node).name == "Full name"
    assert node.value == "t"


def test_a_named_field_gets_its_label_as_description() -> None:
    node = enrich(labelled("Full name"), raw())
    assert (node.name, node.description) == ("n", "Full name")
    same = raw()
    same.name = "Full name"
    assert enrich(labelled("Full name"), same).description == ""


@pytest.mark.parametrize("name", ["", "n"])
def test_the_text_of_a_field_labelled_as_a_secret_is_never_read(name: str) -> None:
    bus = labelled("Password:")
    node = raw()
    node.name = name
    assert enrich(bus, node).value is None
    assert not bus.members("GetText")


def test_configured_patterns_also_keep_text_unread() -> None:
    bus = FakeBus({"/n": FNode("text", text="t")})

    async def run() -> None:
        await _enrich(_Reader(bus, 1e9, lambda: 0.0, ("^n$",)), raw())

    asyncio.run(run())
    assert not bus.members("GetText")


@pytest.mark.parametrize(
    "reply",
    [
        [],
        ["odd"],
        [[]],
        [["odd"]],
        [[[1, [[BUS, "/l"]]]]],  # LABEL_FOR
        [[[2, "odd"]]],
        [[[2, [[":1.99", "/l"]]]]],  # another application's label is never read
    ],
)
def test_odd_relations_give_no_label(reply: list[Any]) -> None:
    bus = labelled("Password:")
    bus.replies[("/n", "GetRelationSet")] = reply
    node = enrich(bus, raw())
    assert (node.name, node.description, node.value) == ("n", "", "t")


def test_a_failing_relation_set_leaves_the_field_as_it_is() -> None:
    bus = labelled("Full name")
    bus.fail[("/n", "GetRelationSet")] = err(ErrorCode.A11Y_UNAVAILABLE)
    assert enrich(bus, raw()).description == ""
