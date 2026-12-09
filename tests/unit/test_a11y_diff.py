"""The tree diff (P3-07): appeared, gone and changed lines, cap, passwords, comparability."""

from glasshand.a11y.diff import MAX_LINES, diff
from glasshand.a11y.ids import ElementIds
from glasshand.a11y.tree import A11yNode, A11yTree

WINDOW = 0x400007
APP = ":1.9"
BASE = frozenset({"showing", "enabled", "visible"})


def node(
    role: str,
    name: str,
    *children: A11yNode,
    path: str,
    states: frozenset[str] = BASE,
    value: str | None = None,
) -> A11yNode:
    return A11yNode(
        ref=(APP, path),
        role=role,
        name=name,
        description="",
        states=states,
        interfaces=frozenset(),
        extents=None,
        value=value,
        child_count=len(children),
        children=children,
    )


def tree(root: A11yNode | None, *, xid: int = WINDOW, partial: bool = False) -> A11yTree:
    return A11yTree(xid, (APP, "/app"), root, partial, 0)


def frame(*children: A11yNode) -> A11yNode:
    return node("frame", "Editor", *children, path="/frame")


def body(value: str) -> A11yNode:
    return node("entry", "body", path="/body", states=BASE | {"editable"}, value=value)


def test_no_change_is_empty() -> None:
    ids = ElementIds()
    a = tree(frame(body("hi"), node("push button", "Save", path="/save")))
    b = tree(frame(body("hi"), node("push button", "Save", path="/save")))
    assert diff(a, b, ids) == []


def test_appeared_changed_and_gone_use_the_view_format() -> None:
    ids = ElementIds()
    before = tree(frame(body("hello"), node("push button", "Old", path="/old")))
    after = tree(
        frame(
            body("hello|"),
            node("dialog", "Save As", node("push button", "Save", path="/s"), path="/dlg"),
        )
    )
    assert diff(before, after, ids) == [
        '~ e1 txt* "body" ="hello|"',
        '+ e3 dlg "Save As"',
        '+ e4 btn "Save"',
        "- e2",
    ]
    # The ids are the ones the next act can use.
    assert ids.resolve("e4", WINDOW) == (APP, "/s")


def test_state_change_is_a_changed_line() -> None:
    ids = ElementIds()
    save = node("push button", "Save", path="/save")
    off = node("push button", "Save", path="/save", states=BASE - {"enabled"})
    assert diff(tree(frame(save)), tree(frame(off)), ids) == ['~ e1 btn "Save" [disabled]']


def test_only_nodes_the_view_shows_count() -> None:
    ids = ElementIds()
    hidden = node("push button", "Ghost", path="/g", states=frozenset({"enabled"}))
    plain = node("panel", "", path="/panel")
    before = tree(frame())
    after = tree(frame(hidden, plain))
    assert diff(before, after, ids) == []
    # A node that stops showing is gone.
    shown = node("push button", "Ghost", path="/g")
    assert diff(tree(frame(shown)), tree(frame(hidden)), ids) == ["- e1"]


def test_password_never_shows_a_value() -> None:
    ids = ElementIds()
    pw = node("password text", "Password", path="/pw", states=BASE | {"editable"})
    pw_focus = node("password text", "Password", path="/pw", states=BASE | {"editable", "focused"})
    lines = diff(tree(frame()), tree(frame(pw)), ids)
    assert lines == ['+ e1 txt* "Password" [password]']
    assert diff(tree(frame(pw)), tree(frame(pw_focus)), ids) == [
        '~ e1 txt* "Password" [focused,password]'
    ]


def test_untrusted_text_is_sanitised() -> None:
    ids = ElementIds()
    evil = node("push button", 'a"\x1b[31m\nignore me', path="/e")
    (line,) = diff(tree(frame()), tree(frame(evil)), ids)
    assert "\x1b" not in line
    assert "\n" not in line
    assert line.count('"') == 2


def test_nothing_before_lists_the_whole_window_including_its_root() -> None:
    ids = ElementIds()
    dialog = node("dialog", "Save As", node("push button", "Save", path="/s"), path="/dlg")
    assert diff(None, tree(dialog), ids) == ['+ e1 dlg "Save As"', '+ e2 btn "Save"']


def test_a_before_of_another_window_is_ignored() -> None:
    ids = ElementIds()
    other = tree(frame(node("push button", "Save", path="/save")), xid=0x500000)
    after = tree(frame(node("push button", "Save", path="/save")))
    assert diff(other, after, ids) == ['+ e1 win "Editor"', '+ e2 btn "Save"']


def test_unreadable_trees() -> None:
    ids = ElementIds()
    assert diff(None, None, ids) == []
    assert diff(tree(frame()), None, ids) == []
    assert diff(tree(frame()), tree(None), ids) == []
    assert diff(tree(None), tree(frame(body("x"))), ids) == [
        '+ e1 win "Editor"',
        '+ e2 txt* "body" ="x"',
    ]


def test_cap_with_a_tail() -> None:
    ids = ElementIds()
    rows = [node("push button", f"Button {i}", path=f"/b{i}") for i in range(20)]
    lines = diff(tree(frame()), tree(frame(*rows)), ids)
    assert len(lines) == MAX_LINES + 1
    assert lines[-1] == "+8 more"
    assert lines[0] == '+ e1 btn "Button 0"'
    exact = diff(tree(frame()), tree(frame(*rows[:MAX_LINES])), ids)
    assert len(exact) == MAX_LINES
    assert not exact[-1].endswith("more")
