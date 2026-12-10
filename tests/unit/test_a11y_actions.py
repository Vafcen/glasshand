"""Element actions over a fake bus (P3-08): facts, DoAction, GrabFocus, InsertText, tree helpers."""

import ast
import asyncio
from pathlib import Path
from typing import Any

import pytest

from glasshand.a11y import actions as actions_module
from glasshand.a11y.actions import (
    ElementFacts,
    ElementOps,
    element_showing,
    facts_of,
    find_node,
    query_shown,
)
from glasshand.a11y.bus import A11yBus
from glasshand.a11y.tree import _STATE_NAMES, A11yNode, A11yTree
from glasshand.errors import ErrorCode, GlasshandError

REF = (":1.9", "/n/1")


def words(*names: str) -> list[int]:
    out = [0, 0]
    for name in names:
        bit = _STATE_NAMES.index(name)
        out[bit // 32] |= 1 << (bit % 32)
    return out


class V:
    def __init__(self, value: Any) -> None:
        self.value = value


class Bus:
    """Answers by member; ``props`` maps a property name to a list of successive values."""

    def __init__(self) -> None:
        self.states = words("showing", "enabled")
        self.ifaces: list[str] = []
        self.props: dict[str, list[Any]] = {}
        self.results: dict[str, Any] = {}
        self.calls: list[tuple[str, str, list[Any] | None]] = []
        self.errors: dict[str, GlasshandError] = {}

    async def call(  # noqa: PLR0913, PLR0917 - mirrors TreeBus.call
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        key = body[1] if member == "Get" and body else member
        expected = (REF[0], "/org/a11y/atspi/accessible/root") if key == "ToolkitName" else REF
        assert (dest, path) == expected
        self.calls.append((member, signature, body))
        if key in self.errors:
            raise self.errors[key]
        if member == "GetState":
            return [self.states]
        if member == "GetInterfaces":
            return [self.ifaces]
        if member == "Get":
            values = self.props[key]
            return [V(values.pop(0) if len(values) > 1 else values[0])]
        return [self.results[member]]

    async def applications(self) -> list[Any]:  # pragma: no cover
        return []


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_facts_with_an_action() -> None:
    bus = Bus()
    bus.ifaces = ["org.a11y.atspi.Action", "org.a11y.atspi.Component"]
    bus.props["NActions"] = [2]
    facts = run(ElementOps(bus).facts(REF))
    assert facts.has_default_action and facts.showing and facts.enabled and facts.can_grab_focus
    assert not facts.can_insert


def test_facts_without_action_reads_no_count() -> None:
    bus = Bus()
    facts = run(ElementOps(bus).facts(REF))
    assert not facts.has_default_action
    assert [c[0] for c in bus.calls] == ["GetState", "GetInterfaces"]


def test_facts_tolerates_an_unreadable_count_but_not_a_gone_object() -> None:
    bus = Bus()
    bus.ifaces = ["org.a11y.atspi.Action"]
    bus.errors["NActions"] = GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "x")
    assert not run(ElementOps(bus).facts(REF)).has_default_action
    bus.errors["NActions"] = GlasshandError(ErrorCode.STALE_ID, "gone")
    with pytest.raises(GlasshandError) as exc:
        run(ElementOps(bus).facts(REF))
    assert exc.value.code is ErrorCode.STALE_ID


@pytest.mark.parametrize(
    ("states", "enabled"),
    [
        (("showing", "enabled"), True),
        (("showing", "sensitive"), True),  # GTK4: no ``enabled``
        (("showing",), False),
        (("enabled",), True),
    ],
)
def test_enabled_is_enabled_or_sensitive(states: tuple[str, ...], enabled: bool) -> None:
    assert ElementFacts(frozenset(states), frozenset()).enabled is enabled


def test_insertion_needs_editable_text_and_text() -> None:
    full = ElementFacts(frozenset({"editable"}), frozenset({"EditableText", "Text"}))
    assert full.can_insert
    assert not ElementFacts(frozenset(), full.interfaces).can_insert
    assert not ElementFacts(full.states, frozenset({"Text"})).can_insert
    assert not ElementFacts(full.states, frozenset({"EditableText"})).can_insert


def test_do_default_action_and_grab_focus() -> None:
    bus = Bus()
    bus.results = {"DoAction": True, "GrabFocus": False}
    ops = ElementOps(bus)
    assert run(ops.do_default_action(REF)) is True
    assert run(ops.grab_focus(REF)) is False
    assert bus.calls[0] == ("DoAction", "i", [0])
    bus.results["DoAction"] = False
    assert run(ops.do_default_action(REF)) is False


def test_insert_at_the_caret_and_verify_the_length() -> None:
    bus = Bus()
    bus.props = {"CharacterCount": [10, 15], "CaretOffset": [4]}
    bus.results = {"InsertText": True}
    run(ElementOps(bus).insert_text(REF, "hello"))
    assert ("InsertText", "isi", [4, "hello", 5]) in bus.calls
    assert not any(c[0] == "GetText" for c in bus.calls)  # the content is never read


@pytest.mark.parametrize(
    ("toolkit", "length"),
    [("gtk", 7), ("GTK", 7), ("Qt", 5), (None, 7)],  # UTF-8 bytes, or UTF-16 units for Qt
)
def test_non_ascii_text_is_measured_in_the_unit_of_the_toolkit(toolkit: Any, length: int) -> None:
    bus = Bus()
    bus.props = {"CharacterCount": [0, 5], "CaretOffset": [0], "ToolkitName": [toolkit]}
    bus.results = {"InsertText": True}
    run(ElementOps(bus).insert_text(REF, "h\u00f3l\u00f1a"))
    assert ("InsertText", "isi", [0, "h\u00f3l\u00f1a", length]) in bus.calls


@pytest.mark.parametrize("caret", [-1, 99, None])
def test_a_bad_caret_inserts_at_the_end(caret: Any) -> None:
    bus = Bus()
    bus.props = {"CharacterCount": [3, 5], "CaretOffset": [caret]}
    bus.results = {"InsertText": True}
    if caret is None:
        bus.props["CaretOffset"] = ["not a number"]
    run(ElementOps(bus).insert_text(REF, "ab"))
    assert ("InsertText", "isi", [3, "ab", 2]) in bus.calls


@pytest.mark.parametrize(
    ("accepted", "after", "message"),
    [
        (False, 3, "did not accept the text"),
        (True, 4, "took 1 of 2 characters"),
        (True, 3, "took 0 of 2"),  # reported success, length unchanged
        (False, 4, "took 1 of 2"),
    ],
)
def test_insert_failures(accepted: bool, after: int, message: str) -> None:
    bus = Bus()
    bus.props = {"CharacterCount": [3, after], "CaretOffset": [0]}
    bus.results = {"InsertText": accepted}
    with pytest.raises(GlasshandError) as exc:
        run(ElementOps(bus).insert_text(REF, "ab"))
    assert exc.value.code is ErrorCode.INVALID_ARGS
    assert message in exc.value.message


def test_insert_without_a_readable_length() -> None:
    bus = Bus()
    bus.props = {"CharacterCount": ["x"]}
    with pytest.raises(GlasshandError) as exc:
        run(ElementOps(bus).insert_text(REF, "ab"))
    assert exc.value.code is ErrorCode.A11Y_UNAVAILABLE
    assert [c[0] for c in bus.calls] == ["Get"]


def node(name: str, *kids: A11yNode, ref: str, states: tuple[str, ...] = ("showing",)) -> A11yNode:
    return A11yNode(
        (":1.9", ref), "push button", name, "", frozenset(states), frozenset({"Action"}),
        None, None, len(kids), kids,
    )  # fmt: skip


def tree_of(root: A11yNode | None) -> A11yTree:
    return A11yTree(1, (":1.9", "/app"), root, False, 3)


def test_tree_helpers() -> None:
    leaf = node("Save", ref="/save")
    hidden = node("Secret", ref="/hidden", states=("visible",))
    root = node("Win", node("Box", leaf, ref="/box"), hidden, ref="/win")
    tree = tree_of(root)
    found = find_node(tree, (":1.9", "/save"))
    assert found is not None and [a.name for a in found[1]] == ["Win", "Box"]
    assert find_node(tree, (":1.9", "/nope")) is None
    assert find_node(tree_of(None), (":1.9", "/save")) is None
    assert facts_of(leaf).showing and facts_of(leaf).interfaces == {"Action"}
    assert element_showing(tree, (":1.9", "/save"))
    assert not element_showing(tree, (":1.9", "/hidden"))
    assert not element_showing(tree, (":1.9", "/nope"))
    assert query_shown(tree, " SAVE ")
    assert query_shown(tree, "push button")
    assert not query_shown(tree, "secret")  # not showing
    assert not query_shown(tree, "  ")
    assert not query_shown(tree_of(None), "save")


# -- the bus guard is unchanged --------------------------------------------------------


@pytest.mark.parametrize(
    ("iface", "member"),
    [
        ("org.freedesktop.DBus.Properties", "Set"),
        ("org.a11y.atspi.EditableText", "SetTextContents"),
        ("org.a11y.atspi.Text", "SetCaretOffset"),
    ],
)
def test_the_bus_still_refuses_every_set_member(iface: str, member: str) -> None:
    bus = A11yBus(0.05)
    with pytest.raises(GlasshandError) as exc:
        run(bus.call(":1.9", "/x", iface, member))
    assert exc.value.code is ErrorCode.INVALID_ARGS


def test_actions_module_only_uses_known_members_and_no_setter() -> None:
    source = Path(actions_module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    members: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            assert not n.value.startswith("Set"), n.value
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef):
            assert not n.name.lower().startswith("set"), n.name
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "call"
            and len(n.args) >= 4
            and isinstance(n.args[3], ast.Constant)
        ):
            members.add(str(n.args[3].value))
    assert members == {"GetState", "GetInterfaces", "DoAction", "GrabFocus", "InsertText", "Get"}
