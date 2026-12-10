"""Decide whether the focused element is sensitive (THREAT_MODEL.md §5.4, DESIGN.md §5).

``classify`` is the one place that says "typing here is refused". It is pure: it looks at an
``A11yNode``, its ancestors and the facts about its window, and never touches the bus. Any match
is sensitive; every doubt is sensitive too (fail closed):

* the window is sensitive (``policy.is_sensitive_window``: polkit/gcr prompters, ``pinentry``,
  askpass, password managers, shell modals);
* the role is ``password text`` or the node has a state of that name (§5.4 item 1);
* the node's name, label or description, or that of an ancestor, matches
  ``policy.is_sensitive_label`` or a configured ``extra_sensitive_patterns`` (§5.4 item 2).
  Top-level roles (frame, window, application, documents) are not searched: a document called
  "passwords.txt" must not block typing in its editor;
* the role is ``terminal`` and its visible text ends in, or contains, a password prompt, or the
  text could not be read in full (§5.4 item 4; terminals are never allowlisted, this is defence
  in depth);
* the role or the states could not be read, the node is defunct or stale, or there is no node
  at all (§5.4 "fail closed"), reason ``UNKNOWN``.

The tree reader folds the names of a field's ``LABELLED_BY`` labels into its name or description,
so a field named only by a sibling label is caught too.

``classify_tree`` picks the focused node(s) of an ``A11yTree`` and classifies each; no focused
node, an unreadable root, or a partial tree whose focused node may have unread children is
``UNKNOWN``. ``make_classifier`` adapts a bus to the ``(window) -> Sensitivity | None`` callable
the ``act`` pipeline uses; ``None`` means AT-SPI is unavailable for that window.

Nothing here keeps or returns a field's text: a ``Sensitivity`` carries only a reason code.
"""

import re
from collections.abc import Awaitable, Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum

from glasshand.a11y.tree import MAX_VALUE_CHARS, A11yNode, A11yTree, TreeBus, read_tree
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import WindowInfo, is_sensitive_label, is_sensitive_window
from glasshand.x11.windows import WindowSnapshot


class Reason(StrEnum):
    """Why a target is sensitive; the value is safe to log (it never contains field text)."""

    WINDOW = "window"
    PASSWORD_ROLE = "password_role"  # noqa: S105 - a reason code, not a password
    PASSWORD_STATE = "password_state"  # noqa: S105 - a reason code, not a password
    LABEL = "label"
    TERMINAL_PROMPT = "terminal_prompt"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Sensitivity:
    """The verdict: ``reason`` is ``None`` exactly when the target is not sensitive."""

    reason: Reason | None = None

    @property
    def sensitive(self) -> bool:
        return self.reason is not None


NOT_SENSITIVE = Sensitivity()
UNKNOWN = Sensitivity(Reason.UNKNOWN)

_PASSWORD = "password text"  # noqa: S105 - AT-SPI role/state name, not a password
_TERMINAL = "terminal"
_FOCUSED = "focused"
_UNREADABLE_ROLES = frozenset({"", "invalid", "unknown"})
_DEAD_STATES = frozenset({"invalid", "defunct", "stale"})
_TOP_LEVEL_ROLES = frozenset(
    {
        "application",
        "desktop frame",
        "frame",
        "window",
        "document frame",
        "document spreadsheet",
        "document presentation",
        "document text",
        "document web",
        "document email",
    }
)
"""Ancestors whose names are document or window titles, not field labels."""

# A password prompt at the end of a line (THREAT_MODEL.md §5.4 item 4), plus sudo's own form.
_TERMINAL_PROMPT = re.compile(
    r"(?:password|passphrase|contraseña|contrasena)[^\n]*:\s*$|\[sudo\][^\n]*:",
    re.IGNORECASE | re.MULTILINE,
)


def _terminal_verdict(node: A11yNode) -> Sensitivity:
    """A terminal is safe only if its text was read in full and shows no password prompt."""
    text = node.value
    if text is None or len(text) >= MAX_VALUE_CHARS:
        return UNKNOWN  # the visible tail (where a prompt is) was not seen
    if _TERMINAL_PROMPT.search(text):
        return Sensitivity(Reason.TERMINAL_PROMPT)
    return NOT_SENSITIVE


def _name_hit(node: A11yNode, patterns: Sequence[str]) -> bool:
    return is_sensitive_label(node.name, patterns) or is_sensitive_label(node.description, patterns)


def _node_verdict(
    node: A11yNode, ancestors: Sequence[A11yNode], patterns: Sequence[str]
) -> Sensitivity:
    """The verdict for a node of a non-sensitive window."""
    if node.role == _PASSWORD:
        return Sensitivity(Reason.PASSWORD_ROLE)
    if _PASSWORD in node.states:
        return Sensitivity(Reason.PASSWORD_STATE)
    if node.role in _UNREADABLE_ROLES or not node.states or node.states & _DEAD_STATES:
        return UNKNOWN
    if _name_hit(node, patterns) or any(
        _name_hit(ancestor, patterns)
        for ancestor in ancestors
        if ancestor.role not in _TOP_LEVEL_ROLES
    ):
        return Sensitivity(Reason.LABEL)
    return _terminal_verdict(node) if node.role == _TERMINAL else NOT_SENSITIVE


def classify(
    node: A11yNode | None,
    ancestors: Sequence[A11yNode],
    window_info: WindowInfo,
    patterns: Sequence[str] = (),
) -> Sensitivity:
    """Classify ``node`` (``None`` = target missing) below ``ancestors`` (root first).

    ``patterns`` are the configured ``extra_sensitive_patterns``; they only add.
    """
    if is_sensitive_window(window_info):
        return Sensitivity(Reason.WINDOW)
    return UNKNOWN if node is None else _node_verdict(node, ancestors, patterns)


def _focused_paths(root: A11yNode) -> Iterator[tuple[A11yNode, tuple[A11yNode, ...]]]:
    """Every focused node with its ancestors (iterative: tree depth is not bounded)."""
    stack: list[tuple[A11yNode, tuple[A11yNode, ...]]] = [(root, ())]
    while stack:
        node, ancestors = stack.pop()
        if _FOCUSED in node.states:
            yield node, ancestors
        below = (*ancestors, node)
        stack.extend((child, below) for child in node.children)


def classify_tree(
    tree: A11yTree, window_info: WindowInfo, patterns: Sequence[str] = ()
) -> Sensitivity:
    """Classify the focused element(s) of ``tree``; sensitive if any one is, or none is found.

    A partial tree is only trusted for a focused node whose children were all read.
    """
    focused = [] if tree.root is None else list(_focused_paths(tree.root))
    if not focused:  # unreadable root, or the focus is not in what was read
        return classify(None, (), window_info)
    for node, ancestors in focused:
        verdict = classify(node, ancestors, window_info, patterns)
        if verdict.sensitive:
            return verdict
        if tree.partial and len(node.children) < node.child_count:
            return UNKNOWN
    return NOT_SENSITIVE


Classifier = Callable[[WindowSnapshot], Awaitable[Sensitivity | None]]
"""Classifies the focused element of a window; ``None`` when AT-SPI is unavailable for it."""

_UNAVAILABLE = frozenset({ErrorCode.A11Y_UNAVAILABLE, ErrorCode.TIMEOUT})


def make_classifier(
    bus: TreeBus,
    patterns: Sequence[str] = (),
    title: Callable[[WindowSnapshot], str | None] = lambda _window: None,
) -> Classifier:
    """A classifier that reads the window's tree over ``bus`` (one bounded read per call).

    ``patterns`` are the configured ``extra_sensitive_patterns``. ``title`` tells apart two
    windows of one application with the same size; it is only asked for allowed windows.
    """

    async def classify_window(window: WindowSnapshot) -> Sensitivity | None:
        try:
            tree = await read_tree(bus, window, title=title(window), secret_labels=patterns)
        except GlasshandError as exc:
            if exc.code in _UNAVAILABLE:
                return None
            raise
        return classify_tree(tree, window.info, patterns)

    return classify_window
