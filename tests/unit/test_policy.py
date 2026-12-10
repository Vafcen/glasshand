"""Table-driven tests for security/policy.py (THREAT_MODEL.md §5.4-5.5)."""

import dataclasses

import pytest

from glasshand.config import AppConfig
from glasshand.security.policy import (
    Chord,
    ChordError,
    DenyReason,
    WindowInfo,
    check_window,
    is_allowed,
    is_forbidden,
    is_sensitive_label,
    is_sensitive_window,
    key_allowed_in_sensitive,
    parse_chord,
)

APPS = (
    AppConfig("gedit", "gedit", "/usr/bin/gedit", ("/usr/bin/gedit",)),
    AppConfig("firefox", "firefox", "/usr/lib/firefox/firefox", ("/usr/bin/firefox",)),
    AppConfig("firefox-snap", "firefox", "/snap/firefox/current/firefox", ("/snap/bin/firefox",)),
)


def win(**changes: object) -> WindowInfo:
    base = WindowInfo("gedit", "Gedit", "/usr/bin/gedit", 100, 100)
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


# --- allowlist -------------------------------------------------------------------------------

ALLOW_ROWS = [
    ("allowed", win(), None),
    ("class matches case-insensitively", win(wm_instance="x", wm_class="GEDIT"), None),
    ("instance matches", win(wm_instance="gedit", wm_class="Other"), None),
    ("no _NET_WM_PID is fine", win(net_wm_pid=None), None),
    (
        "second app with same class",
        win(wm_class="Firefox", wm_instance="Navigator", exe="/snap/firefox/current/firefox"),
        None,
    ),
    ("wrong class", win(wm_class="Nautilus", wm_instance="nautilus"), DenyReason.CLASS_NOT_ALLOWED),
    ("terminal class", win(wm_class="XTerm", wm_instance="xterm"), DenyReason.CLASS_NOT_ALLOWED),
    ("wrong exe", win(exe="/home/evil/gedit"), DenyReason.EXE_MISMATCH),
    ("exe of another app", win(exe="/usr/lib/firefox/firefox"), DenyReason.EXE_MISMATCH),
    ("exe unreadable", win(exe=None), DenyReason.EXE_MISMATCH),
    ("deleted exe", win(exe="/usr/bin/gedit (deleted)"), DenyReason.EXE_MISMATCH),
    ("missing xres pid", win(xres_pid=None), DenyReason.XRES_PID_MISSING),
    (
        "missing xres pid with net pid",
        win(xres_pid=None, net_wm_pid=5),
        DenyReason.XRES_PID_MISSING,
    ),
    ("pid mismatch", win(net_wm_pid=101), DenyReason.PID_MISMATCH),
]


@pytest.mark.parametrize(("label", "window", "reason"), ALLOW_ROWS, ids=[r[0] for r in ALLOW_ROWS])
def test_allowlist(label: str, window: WindowInfo, reason: DenyReason | None) -> None:
    decision = check_window(window, APPS)
    assert decision.reason == reason
    assert decision.allowed is (reason is None)
    assert is_allowed(window, APPS) is (reason is None)


def test_empty_allowlist_denies_everything() -> None:
    assert check_window(win(), ()).reason is DenyReason.CLASS_NOT_ALLOWED


# --- chord parsing -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "modifiers", "keys"),
    [
        ("ctrl+alt+shift+Pause", {"ctrl", "alt", "shift"}, {"pause"}),
        ("Control_L+Alt_R+Shift_L+Break", {"ctrl", "alt", "shift"}, {"pause"}),
        ("RCtrl+LAlt+Del", {"ctrl", "alt"}, {"delete"}),
        ("Left_Ctrl+right_shift+esc", {"ctrl", "shift"}, {"escape"}),
        ("Super", {"super"}, set()),
        ("META+x", {"super"}, {"x"}),
        ("win+Windows", {"super"}, set()),
        ("AltGr+q", {"altgr"}, {"q"}),
        ("ISO_Level3_Shift+q", {"altgr"}, {"q"}),
        ("alt+Sys_Req+b", {"alt"}, {"sysrq", "b"}),
        ("  ctrl + A ", {"ctrl"}, {"a"}),
        ("ctrl+plus", {"ctrl"}, {"+"}),
        ("alt+Left", {"alt"}, {"left"}),
        ("alt+Right", {"alt"}, {"right"}),
        ("shift+PgUp+PgDn+Prior+Next", {"shift"}, {"page_up", "page_down"}),
        (
            "alt+Print+PrtSc+PrintScreen+Print_Screen+bksp+back_space+enter",
            {"alt"},
            {"sysrq", "backspace", "return"},
        ),
        ("ctrl+-", {"ctrl"}, {"-"}),
    ],
)
def test_parse_chord(text: str, modifiers: set[str], keys: set[str]) -> None:
    assert parse_chord(text) == Chord(frozenset(modifiers), frozenset(keys))


@pytest.mark.parametrize("text", ["", "   ", "ctrl+", "+a", "ctrl++a"])
def test_parse_chord_rejects_malformed(text: str) -> None:
    with pytest.raises(ChordError):
        parse_chord(text)


# --- forbidden chords --------------------------------------------------------------------------

FORBIDDEN = [
    # Ctrl+Alt+Delete
    "ctrl+alt+Delete",
    "CTRL+ALT+DEL",
    "Control_L+Alt_L+Delete",
    "alt+ctrl+delete",
    "Ctrl+Alt+Shift+Delete",
    # Ctrl+Alt+Backspace
    "ctrl+alt+BackSpace",
    "control+alt+bksp",
    "Ctrl_R+Alt_R+Back_Space",
    # Alt+SysRq with any key
    "alt+SysRq",
    "Alt+Sys_Req+b",
    "alt+Print+s",
    "Alt_L+SysRq+REISUB",
    "ctrl+alt+sysrq+o",
    "alt+b+sysrq",
    # Super+L
    "super+l",
    "Super_L+L",
    "win+L",
    "meta+l",
    "Super+Shift+l",
    # Alt+F2
    "alt+F2",
    "ALT+f2",
    "Alt_L+F2",
    "alt+ctrl+f2",
    # Ctrl+Alt+T
    "ctrl+alt+t",
    "Control+Alt+T",
    "ctrl_l+alt_l+T",
    # Super alone
    "Super",
    "super_l",
    "Super_R",
    "win",
    "Meta",
    "Windows",
    # any chord with Super, and the shell's screenshot key
    "super+a",
    "super+1",
    "super+shift",
    "Print",
    "ctrl+Print",
    # a forbidden chord with one more key: all keys of a chord go down together
    "ctrl+alt+t+x",
    "ctrl+alt+a+F3",
    "alt+x+F2",
    "ctrl+alt+shift+x+Pause",
    # a letter of another alphabet may sit on the physical "t" key
    "ctrl+alt+\u0435",
    "ctrl+\u00f1",
    # emergency hotkeys
    "ctrl+alt+shift+Pause",
    "Ctrl+Alt+Shift+Break",
    "control+alt+shift+end",
    "Ctrl_L+Alt_L+Shift_L+End",
    # virtual-terminal switch keysyms
    "XF86Switch_VT_3",
    "ctrl+XF86Switch_VT_12",
]
FORBIDDEN += [f"ctrl+alt+F{n}" for n in range(1, 13)]
FORBIDDEN += [f"Control_L+Alt_L+f{n}" for n in range(1, 13)]


@pytest.mark.parametrize("chord", FORBIDDEN)
def test_forbidden_builtin(chord: str) -> None:
    assert is_forbidden(chord)
    assert is_forbidden(parse_chord(chord))


@pytest.mark.parametrize(
    "chord",
    [
        "a",
        "ctrl+c",
        "ctrl+alt+a",
        "ctrl+alt+F13",
        "ctrl+F1",
        "alt+F1",
        "alt+F3",
        "alt+l",
        "ctrl+t",
        "alt+t",
        "Delete",
        "ctrl+shift+Pause",
        "ctrl+alt+Pause",
        "alt+shift+End",
        "F2",
        "Tab",
    ],
)
def test_not_forbidden(chord: str) -> None:
    assert not is_forbidden(chord)


def test_extra_chords_only_add() -> None:
    assert not is_forbidden("ctrl+q")
    assert is_forbidden("ctrl+q", extra=["Control+Q"])
    assert is_forbidden("ctrl+alt+shift+F5", extra=["ctrl+q"])  # built-ins stay
    assert is_forbidden("ctrl+alt+delete", extra=[])
    assert is_forbidden("ctrl+alt+shift+End", extra=["ctrl+q"])
    assert not is_forbidden("ctrl+w", extra=["ctrl+q"])
    # An extra keyless chord matches exactly.
    assert is_forbidden("ctrl+alt", extra=["Ctrl+Alt"])
    assert not is_forbidden("ctrl+alt+shift", extra=["Ctrl+Alt"])


def test_configured_stop_chords_are_forbidden_too() -> None:
    assert not is_forbidden("ctrl+alt+shift+Home")
    assert is_forbidden("ctrl+alt+shift+Home", stop=["ctrl+alt+shift+Home"])


def test_bad_chord_raises() -> None:
    with pytest.raises(ChordError):
        is_forbidden("ctrl+")
    with pytest.raises(ChordError):
        is_forbidden("a", extra=["+"])


# --- sensitive windows -------------------------------------------------------------------------


def sw(
    instance: str = "x", cls: str = "X", exe: str | None = "/usr/bin/x", **kw: object
) -> WindowInfo:
    return WindowInfo(instance, cls, exe, 1, 1, **kw)  # type: ignore[arg-type]


SENSITIVE_WINDOWS = [
    sw("gcr-prompter", "Gcr-prompter"),
    sw(exe="/usr/libexec/gcr-prompter"),
    sw("polkit-gnome-authentication-agent-1", "Polkit-gnome-authentication-agent-1"),
    sw(exe="/usr/lib/policykit-1-gnome/polkit-gnome-authentication-agent-1"),
    sw("polkit-kde-authentication-agent-1", "polkit-kde-authentication-agent-1"),
    sw(exe="/usr/lib/x86_64-linux-gnu/libexec/polkit-kde-authentication-agent-1"),
    sw("lxpolkit", "Lxpolkit"),
    sw("pinentry-gtk-2", "Pinentry-gtk-2"),
    sw("pinentry", "Pinentry"),
    sw(exe="/usr/bin/pinentry-gnome3"),
    sw("ssh-askpass", "Ssh-askpass"),
    sw("x11-ssh-askpass", "X11-ssh-askpass"),
    sw(exe="/usr/lib/ssh/x11-ssh-askpass"),
    sw("keepassxc", "KeePassXC"),
    sw(exe="/usr/bin/keepassxc"),
    sw("bitwarden", "Bitwarden"),
    sw(exe="/opt/Bitwarden/bitwarden"),
    sw("1password", "1Password"),
    sw(exe="/opt/1Password/1password"),
    sw("anything", "Anything", is_shell_modal=True),
    sw("gnome-shell", "Gnome-shell", None, is_shell_modal=True),
]


@pytest.mark.parametrize("window", SENSITIVE_WINDOWS)
def test_sensitive_windows(window: WindowInfo) -> None:
    assert is_sensitive_window(window)


@pytest.mark.parametrize(
    "window",
    [sw(), win(), sw("firefox", "firefox", "/usr/lib/firefox/firefox"), sw("gedit", "Gedit", None)],
)
def test_ordinary_windows_not_sensitive(window: WindowInfo) -> None:
    assert not is_sensitive_window(window)


# --- sensitive labels --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "label",
    [
        "Password",
        "PASSWORD:",
        "Enter your password",
        "Passphrase",
        "Confirm passphrase",
        "Contraseña",
        "Nueva CONTRASEÑA",
        "contrasena",
        "Clave de acceso",
        "PIN",
        "Enter PIN",
        "pin code",
        "PINcode",
        "pin_field",
        "Your PIN:",
        "SMS-OTP",
        "OTP",
        "One-time OTP code",
        "2FA code",
        "Token",
        "API token",
        "Secret key",
        "client_secret",
    ],
)
def test_sensitive_labels(label: str) -> None:
    assert is_sensitive_label(label)


@pytest.mark.parametrize(
    "label",
    [
        "",
        "Name",
        "Search",
        "Email address",
        "Username",
        "Buscar",
        "Nombre",
        "Document body",
        "Shipping address",
        "Opini\u00f3n",
        "Opinion",
        "Spin",
        "Footprint",
        "Laptop",
        "Pinned tabs",
    ],
)
def test_non_sensitive_labels(label: str) -> None:
    assert not is_sensitive_label(label)


def test_extra_label_patterns() -> None:
    assert not is_sensitive_label("Mot de passe")
    assert is_sensitive_label("Mot de passe", ["mot de passe"])
    assert is_sensitive_label("Geheimnis", ["geheim\\w+", "other"])
    assert is_sensitive_label("password", ["geheim"])  # built-ins stay
    assert not is_sensitive_label("Name", ["geheim"])


# --- keys into sensitive targets ---------------------------------------------------------------


@pytest.mark.parametrize("chord", ["Tab", "tab", "shift+Tab", "Shift_L+TAB", "Escape", "esc"])
def test_keys_allowed_in_sensitive(chord: str) -> None:
    assert key_allowed_in_sensitive(chord)
    assert key_allowed_in_sensitive(parse_chord(chord))


@pytest.mark.parametrize(
    "chord",
    [
        "a",
        "Return",
        "ctrl+Tab",
        "ctrl+shift+Tab",
        "alt+Tab",
        "shift+Escape",
        "ctrl+v",
        "BackSpace",
        "Tab+a",
        "shift",
        "",
        "ctrl+",
    ],
)
def test_keys_refused_in_sensitive(chord: str) -> None:
    assert not key_allowed_in_sensitive(chord)
