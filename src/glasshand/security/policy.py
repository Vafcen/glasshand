"""Pure policy decisions: allowlist, forbidden chords, sensitive targets (THREAT_MODEL.md §5.4-5.5).

Nothing here touches X11, AT-SPI or the file system. The callers gather the facts (WM_CLASS,
``/proc/<pid>/exe``, X-Resource and ``_NET_WM_PID`` PIDs, the gnome-shell modal state) and this
module only decides. Everything is default deny and fails closed; configuration can only add to the
built-in forbidden chords and sensitive patterns, never remove from them.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import PurePosixPath

from glasshand.config import DEFAULT_STOP_CHORDS, AppConfig

# --------------------------------------------------------------------------------------------
# Application allowlist (THREAT_MODEL.md §5.5 items 1-2)
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class WindowInfo:
    """Facts about one window, gathered by the caller.

    ``exe`` is the resolved ``/proc/<pid>/exe`` of the X-Resource PID (``None`` if unreadable).
    ``xres_pid`` comes from ``XResQueryClientIds`` and ``net_wm_pid`` from ``_NET_WM_PID``; either
    may be ``None``.
    """

    wm_instance: str
    wm_class: str
    exe: str | None
    xres_pid: int | None
    net_wm_pid: int | None
    is_shell_modal: bool = False


class DenyReason(StrEnum):
    """Why a window was refused; the value goes to the audit log."""

    CLASS_NOT_ALLOWED = "class_not_allowed"
    EXE_MISMATCH = "exe_mismatch"
    XRES_PID_MISSING = "xres_pid_missing"
    PID_MISMATCH = "pid_mismatch"


@dataclass(frozen=True, slots=True)
class Decision:
    """Outcome of an allowlist check; ``reason`` is ``None`` exactly when ``allowed``."""

    allowed: bool
    reason: DenyReason | None = None


_ALLOW = Decision(allowed=True)


def check_window(window: WindowInfo, apps: Iterable[AppConfig]) -> Decision:
    """Decide whether ``window`` belongs to an allowlisted app; default deny.

    Allowed only if WM_CLASS (instance or class, case-insensitive) matches an app, the executable
    equals that app's ``exe`` exactly, the X-Resource PID is known, and ``_NET_WM_PID`` is either
    absent or equal to it.
    """
    names = {window.wm_instance.casefold(), window.wm_class.casefold()}
    by_class = [app for app in apps if app.wm_class.casefold() in names]
    if not by_class:
        return Decision(False, DenyReason.CLASS_NOT_ALLOWED)
    if window.exe is None or not any(app.exe == window.exe for app in by_class):
        return Decision(False, DenyReason.EXE_MISMATCH)
    if window.xres_pid is None:
        return Decision(False, DenyReason.XRES_PID_MISSING)
    if window.net_wm_pid is not None and window.net_wm_pid != window.xres_pid:
        return Decision(False, DenyReason.PID_MISMATCH)
    return _ALLOW


def is_allowed(window: WindowInfo, apps: Iterable[AppConfig]) -> bool:
    """Boolean form of :func:`check_window`."""
    return check_window(window, apps).allowed


# --------------------------------------------------------------------------------------------
# Chords (THREAT_MODEL.md §5.5 item 4)
# --------------------------------------------------------------------------------------------


class ChordError(ValueError):
    """A chord string is empty or malformed."""


@dataclass(frozen=True, slots=True)
class Chord:
    """A normalised chord: canonical modifier names plus lower-case key names."""

    modifiers: frozenset[str]
    keys: frozenset[str]


_MODIFIER_ALIASES: dict[str, str] = {
    "ctrl": "ctrl",
    "control": "ctrl",
    "alt": "alt",
    "shift": "shift",
    "super": "super",
    "meta": "super",
    "win": "super",
    "windows": "super",
    "altgr": "altgr",
    "alt_gr": "altgr",
    "iso_level3_shift": "altgr",
}

_KEY_ALIASES: dict[str, str] = {
    "del": "delete",
    "esc": "escape",
    "enter": "return",
    "bksp": "backspace",
    "back_space": "backspace",
    "break": "pause",
    "pgup": "page_up",
    "prior": "page_up",
    "pgdn": "page_down",
    "next": "page_down",
    "plus": "+",
    "print": "sysrq",
    "prtsc": "sysrq",
    "printscreen": "sysrq",
    "print_screen": "sysrq",
    "sys_req": "sysrq",
}

_SIDE_PREFIXES = ("left_", "right_", "left", "right", "l", "r")
_SIDE_SUFFIXES = ("_l", "_r")
_VT_KEY = re.compile(r"xf86switch_vt_\d+")
_F_KEYS = frozenset(f"f{n}" for n in range(1, 13))


def _modifier_of(token: str) -> str | None:
    """Return the canonical modifier for ``token`` (any side variant), or ``None`` for a key."""
    candidates = [token]
    candidates.extend(token[: -len(s)] for s in _SIDE_SUFFIXES if token.endswith(s))
    candidates.extend(token[len(p) :] for p in _SIDE_PREFIXES if token.startswith(p))
    for candidate in candidates:
        if candidate in _MODIFIER_ALIASES:
            return _MODIFIER_ALIASES[candidate]
    return None


def parse_chord(text: str) -> Chord:
    """Parse ``"ctrl+alt+shift+Pause"``-style text; raise :class:`ChordError` if malformed.

    Modifiers and key names are case-insensitive, left/right variants collapse to one modifier,
    and a bare modifier such as ``"Super"`` yields a chord with modifiers and no keys. Several
    keys are allowed because ``Alt+SysRq+<key>`` is a combination of two.
    """
    modifiers: set[str] = set()
    keys: set[str] = set()
    for raw in text.split("+"):
        token = raw.strip().lower()
        if not token:
            msg = f"empty element in chord {text!r}"
            raise ChordError(msg)
        modifier = _modifier_of(token)
        if modifier is not None:
            modifiers.add(modifier)
        else:
            keys.add(_KEY_ALIASES.get(token, token))
    return Chord(frozenset(modifiers), frozenset(keys))


def _chord(value: str | Chord) -> Chord:
    return value if isinstance(value, Chord) else parse_chord(value)


def _matches(rule: Chord, chord: Chord) -> bool:
    """A rule hits when it has the same keys and its modifiers are held (exactly, if keyless)."""
    if rule.keys != chord.keys:
        return False
    if not rule.keys:
        return rule.modifiers == chord.modifiers
    return rule.modifiers <= chord.modifiers


_BUILTIN_FORBIDDEN: tuple[Chord, ...] = (
    parse_chord("ctrl+alt+delete"),
    parse_chord("ctrl+alt+backspace"),
    *(parse_chord(f"ctrl+alt+{key}") for key in sorted(_F_KEYS)),
    parse_chord("super+l"),
    parse_chord("alt+F2"),
    parse_chord("ctrl+alt+t"),
    parse_chord("super"),
    *(parse_chord(text) for text in DEFAULT_STOP_CHORDS),
)


def is_forbidden(chord: str | Chord, extra: Iterable[str] = (), stop: Iterable[str] = ()) -> bool:
    """Return whether ``chord`` is forbidden.

    The built-ins are Ctrl+Alt+Delete, Ctrl+Alt+Backspace, Ctrl+Alt+F1-F12, Alt+SysRq with any
    key, Super+L, Alt+F2, Ctrl+Alt+T, Super alone and the default emergency-stop chords. ``extra``
    (``[policy] extra_forbidden_chords``) and ``stop`` (the configured stop hotkeys) only add to
    them. Extra modifiers on top of a forbidden combination do not escape it, except that Super
    alone matches only exactly. Raises :class:`ChordError` if ``chord`` or an extra is malformed.
    """
    target = _chord(chord)
    if "alt" in target.modifiers and "sysrq" in target.keys:
        return True
    if any(_VT_KEY.fullmatch(key) for key in target.keys):
        return True
    rules = (*_BUILTIN_FORBIDDEN, *(parse_chord(text) for text in (*extra, *stop)))
    return any(_matches(rule, target) for rule in rules)


_SENSITIVE_NAVIGATION: tuple[Chord, ...] = (
    parse_chord("Tab"),
    parse_chord("shift+Tab"),
    parse_chord("Escape"),
)


def key_allowed_in_sensitive(chord: str | Chord) -> bool:
    """Only Tab, Shift+Tab and Escape may be sent to a sensitive target; fail closed otherwise."""
    try:
        target = _chord(chord)
    except ChordError:
        return False
    return target in _SENSITIVE_NAVIGATION


# --------------------------------------------------------------------------------------------
# Sensitive windows and labels (THREAT_MODEL.md §5.4 items 2-3)
# --------------------------------------------------------------------------------------------

# fnmatch patterns on lower-cased WM_CLASS instance, WM_CLASS class and executable basename.
_SENSITIVE_WINDOW_PATTERNS: tuple[str, ...] = (
    "*gcr-prompter*",
    "*polkit*",
    "pinentry*",
    "*askpass*",
    "*keepassxc*",
    "*bitwarden*",
    "*1password*",
)


def is_sensitive_window(window: WindowInfo) -> bool:
    """Return whether typing into ``window`` must be refused (prompts, vaults, shell modals)."""
    if window.is_shell_modal:
        return True
    names = [window.wm_instance, window.wm_class]
    if window.exe is not None:
        names.append(PurePosixPath(window.exe).name)
    return any(
        fnmatchcase(name.casefold(), pattern)
        for name in names
        for pattern in _SENSITIVE_WINDOW_PATTERNS
    )


# Plain substrings, no word boundaries: "PINcode" or "pin_field" must match too, and a false
# positive only blocks typing. "contrasena" covers Spanish written without the tilde.
_SENSITIVE_LABEL = r"password|passphrase|contraseña|contrasena|clave|PIN|OTP|2FA|token|secret"


@lru_cache(maxsize=32)
def _compile(patterns: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in (_SENSITIVE_LABEL, *patterns)), re.IGNORECASE)


def is_sensitive_label(text: str, extra_patterns: Sequence[str] = ()) -> bool:
    """Return whether a field name, label or description looks like a secret prompt.

    ``extra_patterns`` are the configured regexes (already validated by the config loader).
    """
    return _compile(tuple(extra_patterns)).search(text) is not None
