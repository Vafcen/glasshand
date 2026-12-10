"""Acting on one AT-SPI element: default action, text insertion, focus (DESIGN.md §3.5, §5).

Everything goes through ``A11yBus.call`` (``NO_AUTOSTART``, per-call timeout). The only members
this module sends that change anything are ``Action.DoAction``, ``EditableText.InsertText`` and
``Component.GrabFocus``; none starts with ``Set``, so the bus's refusal of every ``Set*`` member
(and so of ``Properties.Set`` and ``EditableText.SetTextContents``) stays untouched and is not
widened. ``SetTextContents`` is never needed: it would replace a field's whole content.

``find_node``, ``element_showing`` and ``query_shown`` are pure helpers over an ``A11yTree``:
the ``into`` classification and ``wait until`` of ``act`` read a tree and look for a reference
or a query match in it.
"""

from dataclasses import dataclass

from glasshand.a11y.ids import ObjectRef
from glasshand.a11y.tree import (
    _ACCESSIBLE,
    _COMPONENT,
    _PROPERTIES,
    _TEXT,
    A11yNode,
    A11yTree,
    TreeBus,
    reply_interfaces,
    reply_states,
)
from glasshand.errors import ErrorCode, GlasshandError

_ACTION = "org.a11y.atspi.Action"
_EDITABLE_TEXT = "org.a11y.atspi.EditableText"
_APPLICATION = "org.a11y.atspi.Application"
_APP_ROOT = "/org/a11y/atspi/accessible/root"
_SHOWING = "showing"
_ENABLED = "enabled"
_SENSITIVE = "sensitive"
_EDITABLE = "editable"
DEFAULT_ACTION = 0
"""Index of the default action (``click``, ``press``, ``activate``)."""


@dataclass(frozen=True, slots=True)
class ElementFacts:
    """What the acting code needs to know about one element, right now."""

    states: frozenset[str]
    interfaces: frozenset[str]
    """Short names (``"Action"``, ``"EditableText"``)."""
    actions: int = 0
    """``Action.NActions``; read only for elements that have the interface."""

    @property
    def showing(self) -> bool:
        return _SHOWING in self.states

    @property
    def enabled(self) -> bool:
        """``enabled`` or ``sensitive``: GTK4 reports only the latter (same rule as ``view``)."""
        return _ENABLED in self.states or _SENSITIVE in self.states

    @property
    def has_default_action(self) -> bool:
        return "Action" in self.interfaces and self.actions >= 1

    @property
    def can_insert(self) -> bool:
        """Text can be inserted through AT-SPI: editable, with ``EditableText`` and ``Text``."""
        return (
            _EDITABLE in self.states
            and "EditableText" in self.interfaces
            and "Text" in self.interfaces
        )

    @property
    def can_grab_focus(self) -> bool:
        return "Component" in self.interfaces


def facts_of(node: A11yNode) -> ElementFacts:
    """The facts of a node of a freshly read tree (no extra calls)."""
    return ElementFacts(node.states, node.interfaces)


def find_node(tree: A11yTree, ref: ObjectRef) -> tuple[A11yNode, tuple[A11yNode, ...]] | None:
    """The node for ``ref`` with its ancestors (root first), or ``None``. Iterative."""
    if tree.root is None:
        return None
    stack: list[tuple[A11yNode, tuple[A11yNode, ...]]] = [(tree.root, ())]
    while stack:
        node, ancestors = stack.pop()
        if node.ref == ref:
            return node, ancestors
        below = (*ancestors, node)
        stack.extend((child, below) for child in node.children)
    return None


def element_showing(tree: A11yTree, ref: ObjectRef) -> bool:
    """Whether ``ref`` is in the tree and showing."""
    found = find_node(tree, ref)
    return found is not None and _SHOWING in found[0].states


def query_shown(tree: A11yTree, needle: str) -> bool:
    """Whether a showing node's name or role contains ``needle`` (case-insensitive)."""
    wanted = needle.strip().lower()
    if tree.root is None or not wanted:
        return False
    stack = [tree.root]
    while stack:
        node = stack.pop()
        if _SHOWING in node.states and (wanted in node.name.lower() or wanted in node.role):
            return True
        stack.extend(node.children)
    return False


def _int_of(body: list[object]) -> int | None:
    value = body[0] if body else None
    value = getattr(value, "value", value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class ElementOps:
    """Read-and-act calls on single elements over a bus (``A11yBus`` or a fake)."""

    def __init__(self, bus: TreeBus) -> None:
        self._bus = bus

    async def facts(self, ref: ObjectRef) -> ElementFacts:
        """State, interfaces and (for ``Action`` elements) the number of actions.

        ``STALE_ID`` when the object is gone; ``TIMEOUT`` / ``A11Y_UNAVAILABLE`` as they are.
        """
        dest, path = ref
        states = reply_states(await self._bus.call(dest, path, _ACCESSIBLE, "GetState"))
        ifaces = reply_interfaces(await self._bus.call(dest, path, _ACCESSIBLE, "GetInterfaces"))
        actions = 0
        if "Action" in ifaces:
            try:
                actions = await self._prop(ref, _ACTION, "NActions") or 0
            except GlasshandError as exc:
                if exc.code is not ErrorCode.A11Y_UNAVAILABLE:
                    raise
        return ElementFacts(states, ifaces, actions)

    async def do_default_action(self, ref: ObjectRef) -> bool:
        """``Action.DoAction(0)``; ``False`` when the application says it did nothing."""
        body = await self._bus.call(ref[0], ref[1], _ACTION, "DoAction", "i", [DEFAULT_ACTION])
        return bool(body) and body[0] is True

    async def grab_focus(self, ref: ObjectRef) -> bool:
        """``Component.GrabFocus``; ``False`` when the application refused."""
        body = await self._bus.call(ref[0], ref[1], _COMPONENT, "GrabFocus")
        return bool(body) and body[0] is True

    async def insert_text(self, ref: ObjectRef, text: str) -> None:
        """Insert ``text`` at the caret with ``EditableText.InsertText``; no key events at all.

        The result is verified by re-reading ``Text.CharacterCount`` (never the content): it
        must have grown by ``len(text)``. ``INVALID_ARGS`` otherwise (read-only, maximum
        length), saying how many characters were taken.
        """
        try:
            text.encode()
        except UnicodeEncodeError:  # a lone surrogate: no application can take it
            raise GlasshandError(
                ErrorCode.UNMAPPABLE_CHAR, "the text is not valid Unicode (lone surrogate)"
            ) from None
        length = await self._insert_length(ref, text)
        before = await self._prop(ref, _TEXT, "CharacterCount")
        if before is None:
            raise GlasshandError(ErrorCode.A11Y_UNAVAILABLE, "the element has no readable length")
        caret = await self._prop(ref, _TEXT, "CaretOffset")
        if caret is None or not 0 <= caret <= before:
            caret = before
        body = await self._bus.call(
            ref[0], ref[1], _EDITABLE_TEXT, "InsertText", "isi", [caret, text, length]
        )
        accepted = bool(body) and body[0] is True
        after = await self._prop(ref, _TEXT, "CharacterCount")
        gained = max(0, (after if after is not None else before) - before)
        if not accepted and gained == 0:
            raise GlasshandError(ErrorCode.INVALID_ARGS, "the element did not accept the text")
        if gained != len(text):
            raise GlasshandError(
                ErrorCode.INVALID_ARGS, f"the element took {gained} of {len(text)} characters"
            )

    async def _insert_length(self, ref: ObjectRef, text: str) -> int:
        """The ``length`` argument of ``InsertText``: the toolkits disagree on its unit.

        GTK takes UTF-8 bytes, as AT-SPI documents; a character count would cut a multi-byte
        character in half. Qt resizes its UTF-16 string to it, so a byte count would pad it.
        """
        if text.isascii():
            return len(text)
        body = await self._bus.call(
            ref[0], _APP_ROOT, _PROPERTIES, "Get", "ss", [_APPLICATION, "ToolkitName"]
        )
        toolkit = body[0] if body else ""
        toolkit = getattr(toolkit, "value", toolkit)
        if isinstance(toolkit, str) and toolkit.lower().startswith("qt"):
            return len(text.encode("utf-16-le")) // 2
        return len(text.encode())

    async def _prop(self, ref: ObjectRef, iface: str, name: str) -> int | None:
        body = await self._bus.call(ref[0], ref[1], _PROPERTIES, "Get", "ss", [iface, name])
        return _int_of(body)
