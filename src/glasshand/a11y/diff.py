"""Tree diff: the change lines of ``act`` with ``return: "changes"`` (DESIGN.md §3.5).

``diff(before, after, ids)`` compares two reads of one window and returns one line per changed
node, in the format of the text view (``a11y.view.node_text``)::

    + e40 dlg "Save As"          appeared
    - e12                        gone
    ~ e12 txt "body" ="hello|"   role, name, value or states (as printed) changed

Only nodes the view would show count, so a node that was never printable (hidden, unnamed
container) is neither added nor removed. Text comes through the same sanitiser and renderer as the
view; a password node never shows a value. With ``before=None`` (a window that was not there
before) every shown node of ``after``, the window's top-level node included, is ``+``. At most
``MAX_LINES`` lines are returned, then ``+N more``.

``before`` and ``after`` of different windows are not comparable: ``before`` is then ignored.
A partial read cannot be diffed reliably (a node that was not read looks new or gone); callers
fall back to another change text for partial trees.

Every shown node is recorded with ``ElementIds.see``, so ids in the lines are the ones usable in the
next ``act``. No generation is begun: only a view ages ids, or a couple of acts would expire the
ids of a subtree or list page the agent is still working on.

Pure module: no I/O, no clock.
"""

from glasshand.a11y.ids import ElementIds, ObjectRef
from glasshand.a11y.tree import A11yNode, A11yTree
from glasshand.a11y.view import node_text, shown_nodes

MAX_LINES = 12
"""Change lines returned before the ``+N more`` tail."""


def diff(before: A11yTree | None, after: A11yTree | None, ids: ElementIds) -> list[str]:
    """The change lines from ``before`` to ``after`` (empty: nothing a view would show changed)."""
    if after is None or after.root is None:
        return []
    old: dict[ObjectRef, str] = {}
    old_ids: dict[ObjectRef, str] = {}
    base = before.root if before is not None and before.window_xid == after.window_xid else None
    if before is not None and base is not None:
        old_ids = _register(before.window_xid, base, ids, include_root=False)
        old = {n.ref: node_text(n, old_ids[n.ref]) for n in shown_nodes(base)}
    new_ids = _register(after.window_xid, after.root, ids, include_root=base is None)
    lines: list[str] = []
    seen: set[ObjectRef] = set()
    for node in shown_nodes(after.root, include_start=base is None):
        seen.add(node.ref)
        text = node_text(node, new_ids[node.ref])
        previous = old.get(node.ref)
        if previous is None:
            lines.append(f"+ {text}")
        elif previous != text:
            lines.append(f"~ {text}")
    lines.extend(f"- {old_ids[ref]}" for ref in old if ref not in seen)
    return _cap(lines)


def _register(
    xid: int, root: A11yNode, ids: ElementIds, *, include_root: bool
) -> dict[ObjectRef, str]:
    """Issue (or look up) the id of every node view would show, without ageing any id."""
    ids.ensure_generation(xid)
    return {n.ref: ids.see(xid, n.ref) for n in shown_nodes(root, include_start=include_root)}


def _cap(lines: list[str]) -> list[str]:
    if len(lines) <= MAX_LINES:
        return lines
    return [*lines[:MAX_LINES], f"+{len(lines) - MAX_LINES} more"]
