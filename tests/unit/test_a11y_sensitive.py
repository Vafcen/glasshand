"""The sensitive-element classifier (THREAT_MODEL.md §5.4): pure, no bus involved."""

import asyncio
from collections.abc import Awaitable
from dataclasses import replace
from typing import Any

import pytest

from glasshand.a11y.sensitive import (
    NOT_SENSITIVE,
    UNKNOWN,
    Reason,
    Sensitivity,
    classify,
    classify_tree,
    make_classifier,
)
from glasshand.a11y.tree import MAX_VALUE_CHARS, A11yNode, A11yTree
from glasshand.errors import ErrorCode, GlasshandError
from glasshand.security.policy import WindowInfo
from glasshand.x11.connection import Geometry
from glasshand.x11.windows import WindowSnapshot

OK_STATES = frozenset({"showing", "enabled", "editable", "focused"})
PLAIN = WindowInfo("gedit", "Gedit", "/usr/bin/gedit", 1, 1)


def node(  # noqa: PLR0913 - test factory
    role: str = "entry",
    name: str = "Name",
    *,
    description: str = "",
    states: frozenset[str] = OK_STATES,
    value: str | None = None,
    children: tuple[A11yNode, ...] = (),
    child_count: int | None = None,
    path: str = "/n",
) -> A11yNode:
    return A11yNode(
        ref=(":1.1", path),
        role=role,
        name=name,
        description=description,
        states=states,
        interfaces=frozenset(),
        extents=None,
        value=value,
        child_count=len(children) if child_count is None else child_count,
        children=children,
    )


def tree_of(root: A11yNode | None, *, partial: bool = False) -> A11yTree:
    return A11yTree(7, (":1.1", "/root"), root, partial, 0 if root is None else 1)


def reason(verdict: Sensitivity) -> Reason | None:
    return verdict.reason


# -- the §5.4 cases ---------------------------------------------------------------------------


def test_plain_entry_is_not_sensitive() -> None:
    verdict = classify(node(), [node("frame", "notes.txt - gedit")], PLAIN)
    assert verdict == NOT_SENSITIVE
    assert not verdict.sensitive


def test_password_text_role() -> None:
    assert reason(classify(node("password text", ""), [], PLAIN)) is Reason.PASSWORD_ROLE


def test_password_state() -> None:
    states = OK_STATES | {"password text"}
    assert reason(classify(node(states=states), [], PLAIN)) is Reason.PASSWORD_STATE


@pytest.mark.parametrize(
    "exe",
    [
        "/usr/libexec/gcr-prompter",
        "/usr/bin/pinentry-gnome3",
        "/usr/lib/polkit-gnome-authentication-agent-1",
    ],
)
def test_sensitive_windows(exe: str) -> None:
    info = WindowInfo("x", "X", exe, 1, 1)
    assert reason(classify(node(), [], info)) is Reason.WINDOW


def test_shell_modal_window() -> None:
    info = replace(PLAIN, is_shell_modal=True)
    assert reason(classify(node(), [], info)) is Reason.WINDOW
    assert reason(classify(None, [], info)) is Reason.WINDOW


@pytest.mark.parametrize(
    "label",
    [
        "Password",
        "Enter your passphrase",
        "Contraseña",
        "Contrasena actual",
        "Clave de acceso",
        "PIN",
        "Code OTP",
        "2FA code",
        "Access token",
        "Client secret",
        "API key",
        "api_key",
        "Clave API",
        "CVV",
        "cvc2",
        "Card number",
        "Número de tarjeta",
        "Numero de la tarjeta",
        "Tarjeta de crédito",
        "Credit card",
        "Verification code",
        "Código de verificación",
        "Codigo de seguridad",
        "One-time code",
        "Passcode",
        "Seed phrase",
        "Recovery key",
        "Código de recuperación",
    ],
)
def test_label_in_name_or_description(label: str) -> None:
    assert reason(classify(node(name=label), [], PLAIN)) is Reason.LABEL
    assert reason(classify(node(name="", description=label), [], PLAIN)) is Reason.LABEL


def test_label_of_an_ancestor_but_not_of_a_top_level() -> None:
    group = node("panel", "Change password", path="/g")
    assert reason(classify(node(), [node("frame", "Settings"), group], PLAIN)) is Reason.LABEL
    dialog = node("dialog", "", description="Enter the secret", path="/d")
    assert reason(classify(node(), [dialog], PLAIN)) is Reason.LABEL
    # A document or window called "passwords.txt" says nothing about the field.
    titles = [node("frame", "passwords.txt - gedit"), node("document text", "passwords.txt")]
    assert classify(node(), titles, PLAIN) == NOT_SENSITIVE


@pytest.mark.parametrize("name", ["Name", "Save", "Notes", "Search", "Código postal"])
def test_ordinary_labels_pass(name: str) -> None:
    assert classify(node(name=name), [], PLAIN) == NOT_SENSITIVE


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("user@host:~$ sudo ls\n[sudo] password for user: ", Reason.TERMINAL_PROMPT),
        ("Enter passphrase for key '/home/u/.ssh/id':", Reason.TERMINAL_PROMPT),
        ("Contraseña: ", Reason.TERMINAL_PROMPT),
        ("[sudo] contraseña para user:", Reason.TERMINAL_PROMPT),
        ("user@host:~$ ls\nfile\n$ ", None),
    ],
)
def test_terminal_prompt(text: str, expected: Reason | None) -> None:
    verdict = classify(node("terminal", "Terminal", value=text), [], PLAIN)
    assert reason(verdict) is expected


def test_terminal_whose_text_is_not_fully_seen_is_unknown() -> None:
    assert classify(node("terminal", "T", value=None), [], PLAIN) == UNKNOWN
    cut = "x" * MAX_VALUE_CHARS
    assert classify(node("terminal", "T", value=cut), [], PLAIN) == UNKNOWN


# -- fail closed ------------------------------------------------------------------------------


def test_missing_target_is_unknown() -> None:
    assert classify(None, [], PLAIN) == UNKNOWN
    assert reason(UNKNOWN) is Reason.UNKNOWN


@pytest.mark.parametrize("role", ["", "invalid", "unknown"])
def test_unreadable_role_is_unknown(role: str) -> None:
    assert classify(node(role), [], PLAIN) == UNKNOWN


@pytest.mark.parametrize(
    "states", [frozenset[str](), OK_STATES | {"defunct"}, OK_STATES | {"stale"}]
)
def test_unreadable_or_dead_states_are_unknown(states: frozenset[str]) -> None:
    assert classify(node(states=states), [], PLAIN) == UNKNOWN


# -- whole trees ------------------------------------------------------------------------------


def window_tree(focused: A11yNode, *others: A11yNode) -> A11yNode:
    panel = node("panel", "", states=frozenset({"showing"}), children=(*others, focused), path="/p")
    return node(
        "frame", "Test", states=frozenset({"showing", "active"}), children=(panel,), path="/f"
    )


def test_tree_with_a_plain_focused_entry() -> None:
    other = node(name="Notes", states=frozenset({"showing"}), path="/o")
    assert classify_tree(tree_of(window_tree(node(), other)), PLAIN) == NOT_SENSITIVE


def test_tree_with_a_focused_password() -> None:
    password = node("password text", "Password", path="/pw")
    assert reason(classify_tree(tree_of(window_tree(password)), PLAIN)) is Reason.PASSWORD_ROLE


def test_tree_classifies_every_focused_node() -> None:
    password = node("password text", "", path="/pw")
    assert classify_tree(tree_of(window_tree(node(), password)), PLAIN).sensitive


def test_tree_without_a_focused_node_or_root_is_unknown() -> None:
    quiet = node(states=frozenset({"showing", "enabled"}))
    assert classify_tree(tree_of(window_tree(quiet)), PLAIN) == UNKNOWN
    assert classify_tree(tree_of(None, partial=True), PLAIN) == UNKNOWN
    modal = replace(PLAIN, is_shell_modal=True)
    assert reason(classify_tree(tree_of(None, partial=True), modal)) is Reason.WINDOW


def test_partial_tree_needs_the_focused_node_fully_read() -> None:
    skipped = node(child_count=3)  # three children reported, none read
    assert classify_tree(tree_of(window_tree(skipped), partial=True), PLAIN) == UNKNOWN
    assert classify_tree(tree_of(window_tree(skipped), partial=False), PLAIN) == NOT_SENSITIVE
    assert classify_tree(tree_of(window_tree(node()), partial=True), PLAIN) == NOT_SENSITIVE


def test_deep_trees_do_not_recurse() -> None:
    chain = node(path="/leaf")
    for depth in range(3000):
        chain = node(
            "panel", "", states=frozenset({"showing"}), children=(chain,), path=f"/{depth}"
        )
    assert classify_tree(tree_of(chain), PLAIN) == NOT_SENSITIVE


# -- the bus adapter --------------------------------------------------------------------------


async def run(awaitable: Awaitable[Sensitivity | None]) -> Sensitivity | None:
    return await awaitable


def snapshot() -> WindowSnapshot:
    return WindowSnapshot("w1", 7, PLAIN, Geometry(0, 0, 100, 100), "m1", True)


def test_make_classifier_reads_and_classifies(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    async def fake_read(bus: object, window: WindowSnapshot, **kwargs: Any) -> A11yTree:
        seen.append((bus, window.xid, kwargs))
        return tree_of(window_tree(node("password text", "")))

    monkeypatch.setattr("glasshand.a11y.sensitive.read_tree", fake_read)
    bus = object()
    classifier = make_classifier(bus, ("geheim",), lambda _w: "Doc")  # type: ignore[arg-type]
    verdict = asyncio.run(run(classifier(snapshot())))
    assert verdict is not None and verdict.sensitive
    assert seen == [(bus, 7, {"title": "Doc", "secret_labels": ("geheim",)})]


def test_make_classifier_applies_the_configured_patterns(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_read(bus: object, window: WindowSnapshot, **kwargs: Any) -> A11yTree:
        return tree_of(window_tree(node(name="Geheimnis", states=OK_STATES | {"focused"})))

    monkeypatch.setattr("glasshand.a11y.sensitive.read_tree", fake_read)
    plain = make_classifier(object())  # type: ignore[arg-type]
    strict = make_classifier(object(), ("geheim",))  # type: ignore[arg-type]
    assert asyncio.run(run(plain(snapshot()))) == NOT_SENSITIVE
    assert asyncio.run(run(strict(snapshot()))) == Sensitivity(Reason.LABEL)


@pytest.mark.parametrize(
    ("code", "unavailable"),
    [
        (ErrorCode.A11Y_UNAVAILABLE, True),
        (ErrorCode.TIMEOUT, True),
        (ErrorCode.INTERNAL, False),
    ],
)
def test_make_classifier_maps_unavailable_to_none(
    monkeypatch: pytest.MonkeyPatch, code: ErrorCode, unavailable: bool
) -> None:
    async def fail(bus: object, window: WindowSnapshot, **kwargs: Any) -> A11yTree:
        raise GlasshandError(code, "x")

    monkeypatch.setattr("glasshand.a11y.sensitive.read_tree", fail)
    classifier = make_classifier(object())  # type: ignore[arg-type]
    if unavailable:
        assert asyncio.run(run(classifier(snapshot()))) is None
    else:
        with pytest.raises(GlasshandError):
            asyncio.run(run(classifier(snapshot())))
