"""Tests for config loading and validation."""

import os
import stat
from pathlib import Path

import pytest

from glasshand import config as cfg
from glasshand.config import (
    DEFAULT_STOP_CHORDS,
    Config,
    ConfigError,
    Limits,
    default_config_path,
    load_config,
    parse_config,
)

VALID = """
[hotkeys]
stop = ["ctrl+alt+shift+Pause"]

[apps.gedit]
wm_class = "gedit"
exe = "/usr/bin/gedit"
launch = ["/usr/bin/gedit", "--new-window"]
type_without_a11y = true

[apps.firefox]
wm_class = "firefox"
exe = "/usr/lib/firefox/firefox"
launch = ["/usr/bin/firefox"]

[limits]
act_per_s = 5
act_burst = 10
launch_timeout_s = 7.5

[policy]
extra_forbidden_chords = ["super+d"]
extra_sensitive_patterns = ["iban", "^cvv$"]
"""


def write(tmp_path: Path, text: str, mode: int = 0o600) -> Path:
    directory = tmp_path / "glasshand"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / "config.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def refuses(path: Path, fragment: str) -> None:
    with pytest.raises(ConfigError, match=fragment) as info:
        load_config(path)
    assert "\n" not in str(info.value)


def refuses_text(tmp_path: Path, text: str, fragment: str) -> None:
    refuses(write(tmp_path, text), fragment)


def test_valid_round_trip(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, VALID))
    assert config.hotkeys.stop == ("ctrl+alt+shift+Pause",)
    assert [a.name for a in config.apps] == ["gedit", "firefox"]
    gedit = config.apps[0]
    assert gedit.launch == ("/usr/bin/gedit", "--new-window")
    assert gedit.type_without_a11y is True
    assert config.apps[1].type_without_a11y is False
    assert config.limits.act_per_s == 5.0
    assert config.limits.act_burst == 10
    assert config.limits.launch_timeout_s == 7.5
    assert config.limits.steps_per_batch == Limits().steps_per_batch
    assert config.policy.extra_forbidden_chords == ("super+d",)
    assert config.policy.extra_sensitive_patterns == ("iban", "^cvv$")


def test_empty_file_gives_defaults(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, ""))
    assert config == Config()
    assert config.hotkeys.stop == DEFAULT_STOP_CHORDS
    assert config.apps == ()


def test_limits_equal_to_defaults_are_accepted(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, "[limits]\nact_burst = 20\nact_timeout_s = 30\n"))
    assert config.limits == Limits()


def test_config_is_frozen() -> None:
    with pytest.raises(AttributeError):
        Config().limits = Limits()  # type: ignore[misc]


def test_default_path_uses_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert default_config_path({"XDG_CONFIG_HOME": str(tmp_path)}) == (
        tmp_path / "glasshand" / "config.toml"
    )
    monkeypatch.setenv("HOME", str(tmp_path))
    expected = tmp_path / ".config" / "glasshand" / "config.toml"
    assert default_config_path({}) == expected
    assert default_config_path({"XDG_CONFIG_HOME": "relative/dir"}) == expected
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert default_config_path() == expected


def test_load_default_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    write(tmp_path, VALID)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert load_config().apps[0].name == "gedit"


def test_missing_file_names_expected_path(tmp_path: Path) -> None:
    (tmp_path / "glasshand").mkdir(mode=0o700)
    path = tmp_path / "glasshand" / "config.toml"
    refuses(path, f"not found: create {path}")


def test_missing_directory(tmp_path: Path) -> None:
    refuses(tmp_path / "nope" / "config.toml", "cannot be opened")


def test_symlink_refused(tmp_path: Path) -> None:
    real = write(tmp_path, VALID)
    link = real.parent / "link.toml"
    link.symlink_to(real)
    refuses(link, "is a symlink")


@pytest.mark.parametrize("mode", [0o640, 0o644, 0o660, 0o400, 0o700, 0o601])
def test_bad_mode_refused(tmp_path: Path, mode: int) -> None:
    refuses(write(tmp_path, VALID, mode), "must have mode 0600")


def test_wrong_file_owner_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = write(tmp_path, VALID)
    real = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real + 1)
    refuses(path, "config directory .* must be owned")


def test_wrong_file_owner_with_owned_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = write(tmp_path, VALID)
    real_fstat = os.fstat

    def fake_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if stat.S_ISREG(info.st_mode):
            values = list(info)
            values[stat.ST_UID] = info.st_uid + 1
            return os.stat_result(values)
        return info

    monkeypatch.setattr(os, "fstat", fake_fstat)
    refuses(path, "config file .* must be owned")


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777, 0o720])
def test_writable_directory_refused(tmp_path: Path, mode: int) -> None:
    path = write(tmp_path, VALID)
    path.parent.chmod(mode)
    refuses(path, "must not be group- or world-writable")


def test_not_regular_file_refused(tmp_path: Path) -> None:
    directory = tmp_path / "glasshand"
    directory.mkdir(mode=0o700)
    fifo = directory / "config.toml"
    os.mkfifo(fifo, 0o600)
    refuses(fifo, "must be a regular file")


def test_directory_as_config_refused(tmp_path: Path) -> None:
    directory = tmp_path / "glasshand"
    directory.mkdir(mode=0o700)
    (directory / "config.toml").mkdir(mode=0o600)
    refuses(directory / "config.toml", "cannot be opened|regular file")


def test_open_failure_on_file_refused(tmp_path: Path) -> None:
    # A path component below a regular file cannot be opened (ENOTDIR).
    path = write(tmp_path, VALID)
    refuses(path / "x" / "config.toml", "cannot be opened")


def test_oversize_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cfg, "MAX_CONFIG_BYTES", 10)
    refuses_text(tmp_path, "# " + "x" * 50, "larger than 10 bytes")


def test_invalid_utf8_refused(tmp_path: Path) -> None:
    path = write(tmp_path, "")
    path.write_bytes(b"\xff\xfe")
    refuses(path, "not valid UTF-8")


def test_invalid_toml_refused(tmp_path: Path) -> None:
    refuses_text(tmp_path, "this is = = not toml", "invalid TOML")


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("extra = 1", "unknown key.*extra"),
        ("[hotkeys]\nfoo = 1", r"unknown key.*foo"),
        ('[apps.a]\nwm_class="a"\nexe="/a"\nlaunch=["/a"]\nbad=1', "unknown key.*bad"),
        ("[limits]\nfoo = 1", "unknown key.*foo"),
        ("[policy]\nfoo = 1", "unknown key.*foo"),
    ],
)
def test_unknown_keys_refused(tmp_path: Path, text: str, fragment: str) -> None:
    refuses_text(tmp_path, text, fragment)


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("hotkeys = 1", r"\[hotkeys\] must be a table"),
        ('[hotkeys]\nstop = "x"', "non-empty list of strings"),
        ("[hotkeys]\nstop = []", "non-empty list of strings"),
        ("[hotkeys]\nstop = [1]", "non-empty string"),
        ('[hotkeys]\nstop = [" "]', "non-empty string"),
        ("apps = 1", r"\[apps\] must be a table"),
        ("[apps]\na = 1", r"\[apps.a\] must be a table"),
        ('[apps.a]\nwm_class = 1\nexe = "/a"\nlaunch = ["/a"]', "wm_class must be"),
        ('[apps.a]\nwm_class = "a"\nexe = "/a"\nlaunch = "/a"', "launch must be"),
        ('[apps.a]\nwm_class = "a"\nexe = "/a"\nlaunch = ["/a"]\ntype_without_a11y = 1', "boolean"),
        ('[apps.a]\nwm_class = "a"\nexe = "/a"', "missing required key launch"),
        ("[limits]\nact_burst = 1.5", "must be an integer"),
        ("[limits]\nact_burst = true", "must be an integer"),
        ('[limits]\nact_per_s = "5"', "must be a number"),
        ("[limits]\nact_per_s = true", "must be a number"),
        ("[limits]\nact_per_s = 0", "greater than zero"),
        ("[limits]\nact_per_s = -1", "greater than zero"),
        ("[policy]\nextra_forbidden_chords = 1", "must be a list"),
        ("[policy]\nextra_sensitive_patterns = [1]", "non-empty string"),
    ],
)
def test_wrong_types_refused(tmp_path: Path, text: str, fragment: str) -> None:
    refuses_text(tmp_path, text, fragment)


@pytest.mark.parametrize(
    "text",
    [
        "[limits]\nact_per_s = 11",
        "[limits]\nact_burst = 21",
        "[limits]\nsteps_per_batch = 51",
        "[limits]\nact_timeout_s = 30.5",
        "[limits]\nlaunches_per_s = 1",
        "[limits]\nx_request_timeout_s = 2",
    ],
)
def test_limit_above_default_refused(tmp_path: Path, text: str) -> None:
    refuses_text(tmp_path, text, "can only be lowered")


def test_bad_regex_refused(tmp_path: Path) -> None:
    refuses_text(tmp_path, '[policy]\nextra_sensitive_patterns = ["("]', "invalid regex")


@pytest.mark.parametrize("exe", ["usr/bin/gedit", "./gedit", "/usr/../bin/gedit"])
def test_bad_exe_refused(tmp_path: Path, exe: str) -> None:
    text = f'[apps.a]\nwm_class="a"\nexe="{exe}"\nlaunch=["/usr/bin/a"]'
    refuses_text(tmp_path, text, "exe must be an absolute path")


def test_relative_launch_argv0_refused(tmp_path: Path) -> None:
    text = '[apps.a]\nwm_class="a"\nexe="/usr/bin/a"\nlaunch=["a"]'
    refuses_text(tmp_path, text, r"launch\[0\] must be an absolute path")


def test_empty_launch_refused(tmp_path: Path) -> None:
    text = '[apps.a]\nwm_class="a"\nexe="/usr/bin/a"\nlaunch=[]'
    refuses_text(tmp_path, text, "launch must be a non-empty list")


@pytest.mark.parametrize(
    ("wm_class", "exe", "argv0"),
    [
        ("XTerm", "/usr/bin/a", "/usr/bin/a"),
        ("a", "/usr/bin/gnome-terminal", "/usr/bin/a"),
        ("a", "/usr/bin/a", "/usr/bin/konsole"),
        ("Gnome-Terminal", "/usr/bin/a", "/usr/bin/a"),
    ],
)
def test_terminal_with_type_without_a11y_refused(
    tmp_path: Path, wm_class: str, exe: str, argv0: str
) -> None:
    text = (
        f'[apps.t]\nwm_class="{wm_class}"\nexe="{exe}"\nlaunch=["{argv0}"]\n'
        "type_without_a11y = true"
    )
    refuses_text(tmp_path, text, "never allowed for terminals")


def test_terminal_without_flag_is_not_rejected_by_this_rule() -> None:
    config = parse_config(
        {
            "apps": {
                "t": {"wm_class": "xterm", "exe": "/usr/bin/xterm", "launch": ["/usr/bin/xterm"]}
            }
        }
    )
    assert config.apps[0].type_without_a11y is False


def test_exe_symlinks_are_resolved_like_proc_exe(tmp_path: Path) -> None:
    real = tmp_path / "real" / "app"
    real.parent.mkdir()
    real.touch()
    (tmp_path / "current").symlink_to("real")  # as /snap/<name>/current
    text = {"wm_class": "a", "exe": f"{tmp_path}/current/app", "launch": ["/usr/bin/a"]}
    (app,) = cfg.parse_config({"apps": {"a": text}}).apps
    assert app.exe == str(real)


def test_a_symlink_does_not_hide_a_terminal(tmp_path: Path) -> None:
    (tmp_path / "xterm").touch()
    (tmp_path / "editor").symlink_to("xterm")
    text = {
        "wm_class": "a", "exe": f"{tmp_path}/editor", "launch": ["/usr/bin/a"],
        "type_without_a11y": True,
    }  # fmt: skip
    with pytest.raises(ConfigError, match="never allowed for terminals"):
        cfg.parse_config({"apps": {"a": text}})
