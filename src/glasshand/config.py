"""Configuration loading and strict validation (DESIGN.md §6, §8, §9; THREAT_MODEL.md §5.3-5.5).

The bridge only reads ``$XDG_CONFIG_HOME/glasshand/config.toml``; nothing here writes it. The file
is the trust root for the allowlist, so it is opened without following symlinks and its owner and
mode are checked on the opened descriptor. Any problem raises :class:`ConfigError` with a one-line
message and the bridge refuses to start. Unknown keys and wrong types are rejected everywhere,
limits and timeouts can only be lowered, and policy lists can only be extended.
"""

import errno
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path, PurePosixPath

DEFAULT_STOP_CHORDS: tuple[str, ...] = ("ctrl+alt+shift+Pause", "ctrl+alt+shift+End")
"""Both emergency-stop chords of DESIGN.md §10.2."""

MAX_CONFIG_BYTES = 1024 * 1024

# Lower-case WM_CLASS values and executable basenames that are terminals or shells. An app that
# matches may never get ``type_without_a11y`` (THREAT_MODEL.md §5.4).
TERMINAL_NAMES: frozenset[str] = frozenset(
    {
        "alacritty",
        "bash",
        "cool-retro-term",
        "dash",
        "fish",
        "foot",
        "ghostty",
        "gnome-console",
        "gnome-terminal",
        "gnome-terminal-server",
        "guake",
        "hyper",
        "io.elementary.terminal",
        "kgx",
        "kitty",
        "konsole",
        "lxterminal",
        "mate-terminal",
        "org.gnome.console",
        "org.gnome.ptyxis",
        "ptyxis",
        "qterminal",
        "rxvt",
        "sakura",
        "screen",
        "sh",
        "st",
        "terminator",
        "terminology",
        "tilix",
        "tmux",
        "urxvt",
        "uxterm",
        "wezterm",
        "wezterm-gui",
        "x-terminal-emulator",
        "xfce4-terminal",
        "xterm",
        "yakuake",
        "zsh",
    }
)


class ConfigError(Exception):
    """The configuration is missing, unsafe or invalid; the bridge must not start."""


@dataclass(frozen=True, slots=True)
class Hotkeys:
    """Emergency-stop chords."""

    stop: tuple[str, ...] = DEFAULT_STOP_CHORDS


@dataclass(frozen=True, slots=True)
class AppConfig:
    """One allowlisted application."""

    name: str
    wm_class: str
    exe: str
    launch: tuple[str, ...]
    type_without_a11y: bool = False


@dataclass(frozen=True, slots=True)
class Limits:
    """Rate limits (DESIGN.md §8) and timeouts in seconds (§6). Defaults are the ceilings."""

    act_per_s: float = 10.0
    act_burst: int = 20
    steps_per_batch: int = 50
    type_chars_per_s: float = 30.0
    clicks_per_s: float = 20.0
    screenshots_per_s: float = 2.0
    views_per_s: float = 4.0
    launches_per_s: float = 0.2  # one launch per 5 s
    x_request_timeout_s: float = 1.0
    atspi_call_timeout_s: float = 1.5
    view_timeout_s: float = 5.0
    act_timeout_s: float = 30.0
    launch_timeout_s: float = 15.0
    key_held_timeout_s: float = 1.5


@dataclass(frozen=True, slots=True)
class Policy:
    """Additions to the built-in policy; they can never remove built-in entries."""

    extra_forbidden_chords: tuple[str, ...] = ()
    extra_sensitive_patterns: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Config:
    """The validated configuration."""

    hotkeys: Hotkeys = field(default_factory=Hotkeys)
    apps: tuple[AppConfig, ...] = ()
    limits: Limits = field(default_factory=Limits)
    policy: Policy = field(default_factory=Policy)


_INT_LIMITS = frozenset({"act_burst", "steps_per_batch"})


def default_config_path(env: Mapping[str, str] | None = None) -> Path:
    """Return ``$XDG_CONFIG_HOME/glasshand/config.toml``, defaulting to ``~/.config``.

    A relative ``XDG_CONFIG_HOME`` is ignored, as the XDG specification requires.
    """
    environ = os.environ if env is None else env
    base = environ.get("XDG_CONFIG_HOME", "")
    root = Path(base) if base and os.path.isabs(base) else Path.home() / ".config"
    return root / "glasshand" / "config.toml"


def load_config(path: Path | None = None) -> Config:
    """Read, check and validate the configuration file; raise ``ConfigError`` on any problem."""
    target = default_config_path() if path is None else path
    raw = _read_checked(target)
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        msg = f"{target}: invalid TOML: {exc}"
        raise ConfigError(msg) from exc
    except RecursionError as exc:  # a few hundred nested brackets exhaust the pure-Python parser
        msg = f"{target}: invalid TOML: nested too deeply"
        raise ConfigError(msg) from exc
    return parse_config(data)


def parse_config(data: Mapping[str, object]) -> Config:
    """Validate an already-parsed TOML document strictly."""
    _only_keys(data, {"hotkeys", "apps", "limits", "policy"}, "config")
    return Config(
        hotkeys=_parse_hotkeys(_table(data, "hotkeys")),
        apps=_parse_apps(_table(data, "apps")),
        limits=_parse_limits(_table(data, "limits")),
        policy=_parse_policy(_table(data, "policy")),
    )


# --- file checks ---------------------------------------------------------------------------


def _read_checked(target: Path) -> str:
    parent = target.parent
    uid = os.getuid()
    try:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as exc:
        msg = f"config directory {parent} cannot be opened: {exc.strerror}"
        raise ConfigError(msg) from exc
    try:
        dir_stat = os.fstat(dir_fd)
        if dir_stat.st_uid != uid:
            msg = f"config directory {parent} must be owned by the current user"
            raise ConfigError(msg)
        if dir_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            msg = f"config directory {parent} must not be group- or world-writable"
            raise ConfigError(msg)
        return _read_file(dir_fd, target, uid)
    finally:
        os.close(dir_fd)


def _read_file(dir_fd: int, target: Path, uid: int) -> str:
    try:
        fd = os.open(
            target.name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=dir_fd,
        )
    except FileNotFoundError as exc:
        msg = f"config file not found: create {target} (mode 0600); there is no default allowlist"
        raise ConfigError(msg) from exc
    except OSError as exc:
        # O_NOFOLLOW on a symlink fails with ELOOP.
        reason = "is a symlink" if exc.errno == errno.ELOOP else f"cannot be opened: {exc.strerror}"
        msg = f"config file {target} {reason}"
        raise ConfigError(msg) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            msg = f"config file {target} must be a regular file"
            raise ConfigError(msg)
        if info.st_uid != uid:
            msg = f"config file {target} must be owned by the current user"
            raise ConfigError(msg)
        if stat.S_IMODE(info.st_mode) != 0o600:  # noqa: PLR2004 - the required mode
            msg = (
                f"config file {target} must have mode 0600, found {stat.S_IMODE(info.st_mode):04o}"
            )
            raise ConfigError(msg)
        if info.st_size > MAX_CONFIG_BYTES:
            msg = f"config file {target} is larger than {MAX_CONFIG_BYTES} bytes"
            raise ConfigError(msg)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            blob = handle.read(MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError as exc:
        msg = f"config file {target} is not valid UTF-8"
        raise ConfigError(msg) from exc


# --- schema helpers ------------------------------------------------------------------------


def _only_keys(table: Mapping[str, object], allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        msg = f"unknown key(s) in {where}: {', '.join(unknown)}"
        raise ConfigError(msg)


def _table(parent: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = parent.get(key, {})
    if not isinstance(value, dict):
        msg = f"[{key}] must be a table"
        raise ConfigError(msg)
    return value


def _string(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        msg = f"{where} must be a non-empty string"
        raise ConfigError(msg)
    return value


def _string_list(value: object, where: str, *, allow_empty: bool) -> tuple[str, ...]:
    if not isinstance(value, list) or (not allow_empty and not value):
        msg = f"{where} must be a {'list' if allow_empty else 'non-empty list'} of strings"
        raise ConfigError(msg)
    return tuple(_string(item, f"{where} entries") for item in value)


def _absolute(value: str, where: str) -> str:
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts:
        msg = f"{where} must be an absolute path without '..': {value!r}"
        raise ConfigError(msg)
    return value


# --- sections ------------------------------------------------------------------------------


def _parse_hotkeys(table: Mapping[str, object]) -> Hotkeys:
    _only_keys(table, {"stop"}, "[hotkeys]")
    if "stop" not in table:
        return Hotkeys()
    return Hotkeys(stop=_string_list(table["stop"], "[hotkeys] stop", allow_empty=False))


def _parse_apps(table: Mapping[str, object]) -> tuple[AppConfig, ...]:
    return tuple(_parse_app(name, entry) for name, entry in table.items())


def _parse_app(name: str, entry: object) -> AppConfig:
    where = f"[apps.{name}]"
    if not isinstance(entry, dict):
        msg = f"{where} must be a table"
        raise ConfigError(msg)
    _only_keys(entry, {"wm_class", "exe", "launch", "type_without_a11y"}, where)
    for required in ("wm_class", "exe", "launch"):
        if required not in entry:
            msg = f"{where} is missing required key {required}"
            raise ConfigError(msg)
    wm_class = _string(entry["wm_class"], f"{where} wm_class")
    exe = _absolute(_string(entry["exe"], f"{where} exe"), f"{where} exe")
    launch = _string_list(entry["launch"], f"{where} launch", allow_empty=False)
    _absolute(launch[0], f"{where} launch[0]")
    flag = entry.get("type_without_a11y", False)
    if not isinstance(flag, bool):
        msg = f"{where} type_without_a11y must be a boolean"
        raise ConfigError(msg)
    # A window's executable is compared with its symlinks resolved, as /proc/<pid>/exe is.
    real_exe = os.path.realpath(exe)
    if flag and (_is_terminal(wm_class, exe, launch[0]) or _is_terminal("", real_exe, "")):
        msg = f"{where} is a terminal; type_without_a11y is never allowed for terminals"
        raise ConfigError(msg)
    return AppConfig(
        name=name, wm_class=wm_class, exe=real_exe, launch=launch, type_without_a11y=flag
    )


def _is_terminal(wm_class: str, exe: str, argv0: str) -> bool:
    candidates = {
        wm_class.lower(),
        PurePosixPath(exe).name.lower(),
        PurePosixPath(argv0).name.lower(),
    }
    return not candidates.isdisjoint(TERMINAL_NAMES)


def _parse_limits(table: Mapping[str, object]) -> Limits:
    defaults = Limits()
    names = {f.name for f in fields(Limits)}
    _only_keys(table, names, "[limits]")
    values: dict[str, float] = {}
    for key, raw in table.items():
        where = f"[limits] {key}"
        ceiling = getattr(defaults, key)
        if key in _INT_LIMITS:
            if isinstance(raw, bool) or not isinstance(raw, int):
                msg = f"{where} must be an integer"
                raise ConfigError(msg)
        elif isinstance(raw, bool) or not isinstance(raw, int | float):
            msg = f"{where} must be a number"
            raise ConfigError(msg)
        if raw <= 0:
            msg = f"{where} must be greater than zero"
            raise ConfigError(msg)
        if raw > ceiling:
            msg = f"{where} = {raw} exceeds the default {ceiling}; limits can only be lowered"
            raise ConfigError(msg)
        values[key] = raw if key in _INT_LIMITS else float(raw)
    return Limits(**values)  # type: ignore[arg-type]  # values are validated per field above


def _parse_policy(table: Mapping[str, object]) -> Policy:
    _only_keys(table, {"extra_forbidden_chords", "extra_sensitive_patterns"}, "[policy]")
    chords = _string_list(
        table.get("extra_forbidden_chords", []), "[policy] extra_forbidden_chords", allow_empty=True
    )
    patterns = _string_list(
        table.get("extra_sensitive_patterns", []),
        "[policy] extra_sensitive_patterns",
        allow_empty=True,
    )
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            msg = f"[policy] extra_sensitive_patterns: invalid regex {pattern!r}: {exc}"
            raise ConfigError(msg) from exc
    return Policy(extra_forbidden_chords=chords, extra_sensitive_patterns=patterns)
