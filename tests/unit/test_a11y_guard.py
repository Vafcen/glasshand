import time
from pathlib import Path

import pytest
from tests.a11y_guard import (
    FlipAllowance,
    a11y_schemas,
    diff_snapshots,
    find_forbidden_dbus_calls,
    find_processes,
    scan_source_tree,
)

DCONF_WRITE = """\
method call time=1700000000.1 sender=:1.42 -> destination=ca.desrt.dconf serial=7 \
path=/ca/desrt/dconf/Writer/user; interface=ca.desrt.dconf.Writer; member=Change
   array of bytes [ 00 ]
   string "tag"
"""

A11Y_SET = """\
method call time=1700000001.2 sender=:1.50 -> destination=org.a11y.Bus serial=3 \
path=/org/a11y/bus; interface=org.freedesktop.DBus.Properties; member=Set
   string "org.a11y.Status"
   string "ScreenReaderEnabled"
   variant       boolean true
"""

INNOCENT_SET = """\
method call time=1700000002.3 sender=:1.51 -> destination=org.example.App serial=4 \
path=/org/example; interface=org.freedesktop.DBus.Properties; member=Set
   string "org.example.Thing"
   string "Volume"
   variant       double 0.5
"""

INNOCENT_GET = """\
method call time=1700000003.4 sender=:1.52 -> destination=org.a11y.Bus serial=5 \
path=/org/a11y/bus; interface=org.freedesktop.DBus.Properties; member=Get
   string "org.a11y.Status"
   string "ScreenReaderEnabled"
"""

SIGNAL = """\
signal time=1700000004.5 sender=:1.1 -> destination=(null destination) serial=9 \
path=/org/freedesktop/DBus; interface=org.freedesktop.DBus; member=NameOwnerChanged
   string "org.a11y.Status"
"""


def test_detects_dconf_writer_call() -> None:
    assert len(find_forbidden_dbus_calls(DCONF_WRITE)) == 1


def test_detects_a11y_status_set() -> None:
    assert len(find_forbidden_dbus_calls(A11Y_SET)) == 1


def test_ignores_innocent_traffic() -> None:
    assert find_forbidden_dbus_calls(INNOCENT_SET + INNOCENT_GET + SIGNAL) == []


def test_finds_forbidden_calls_among_innocent_ones() -> None:
    mixed = INNOCENT_SET + DCONF_WRITE + INNOCENT_GET + A11Y_SET + SIGNAL
    found = find_forbidden_dbus_calls(mixed)
    assert len(found) == 2
    assert "ca.desrt.dconf.Writer" in found[0]
    assert "org.freedesktop.DBus.Properties" in found[1]


def test_empty_output_is_clean() -> None:
    assert find_forbidden_dbus_calls("") == []
    assert find_forbidden_dbus_calls("\n\n") == []


def test_set_without_body_is_not_flagged() -> None:
    header = A11Y_SET.splitlines()[0] + "\n"
    assert find_forbidden_dbus_calls(header) == []


def test_diff_snapshots() -> None:
    same = "a b 1\nc d 2\n"
    assert diff_snapshots(same, same) == []
    changed = diff_snapshots(same, "a b 1\nc d 3\n")
    assert "-c d 2" in changed
    assert "+c d 3" in changed


def test_a11y_schemas_selection() -> None:
    schemas = [
        "org.gnome.desktop.a11y",
        "org.gnome.desktop.a11y.applications",
        "org.gnome.desktop.a11y.keyboard\n",
        "org.gnome.desktop.a11yfoo",
        "org.gnome.desktop.interface",
        "org.gnome.desktop.background",
    ]
    assert a11y_schemas(schemas) == [
        "org.gnome.desktop.a11y",
        "org.gnome.desktop.a11y.applications",
        "org.gnome.desktop.a11y.keyboard",
        "org.gnome.desktop.interface",
    ]


def test_find_processes(tmp_path: Path) -> None:
    for pid, comm in (("101", "orca\n"), ("102", "bash\n"), ("103", "orca\n")):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "comm").write_text(comm)
    (tmp_path / "104").mkdir()  # exited: no comm file
    (tmp_path / "self").mkdir()
    (tmp_path / "version").write_text("x")
    assert find_processes("orca", tmp_path) == [101, 103]
    assert find_processes("nothing", tmp_path) == []


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("x = 'screen-reader-enabled'", "screen-reader-enabled"),
        ("Toolkit-Accessibility", "toolkit-accessibility"),
        ("subprocess.run(['gsettings'])", "gsettings"),
        ("import dconf", "dconf"),
        ("start Orca now", "orca"),
        ("import gi", "import gi"),
        ("from gi.repository import Gio", "from gi"),
        ("ScreenReaderEnabled", "ScreenReaderEnabled"),
    ],
)
def test_scan_flags_each_forbidden_string(tmp_path: Path, text: str, rule: str) -> None:
    (tmp_path / "mod.py").write_text(text + "\n")
    findings = scan_source_tree(tmp_path)
    assert any(finding.endswith(rule) for finding in findings)
    assert findings[0].startswith("mod.py:1:")


def test_scan_ignores_innocent_words_and_pycache(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("orchestra = 'giant'\nimport git\n")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "x.pyc").write_text("gsettings")
    (tmp_path / "sub").mkdir()
    assert scan_source_tree(tmp_path) == []


def test_scan_exempts_screen_reader_name_only_in_a11y_bus(tmp_path: Path) -> None:
    bus = tmp_path / "glasshand" / "a11y" / "bus.py"
    bus.parent.mkdir(parents=True)
    bus.write_text("NAME = 'ScreenReaderEnabled'\nimport gi\n")
    findings = scan_source_tree(tmp_path)
    assert findings == ["glasshand/a11y/bus.py:2: import gi"]


# -- the narrow O5 allowance -----------------------------------------------------------------

IS_ENABLED_SET = A11Y_SET.replace("ScreenReaderEnabled", "IsEnabled")
STRING_SET = A11Y_SET.replace("boolean true", 'string "yes"')
OTHER_SENDER_SET = A11Y_SET.replace("sender=:1.50", "sender=:1.99")
OTHER_DEST_SET = A11Y_SET.replace("destination=org.a11y.Bus", "destination=org.example.Bus")


def allowance(sender: str = ":1.50") -> FlipAllowance:
    flip = FlipAllowance()
    flip.begin(sender)
    return flip


def test_no_allowance_by_default() -> None:
    assert len(find_forbidden_dbus_calls(A11Y_SET, None)) == 1
    assert len(find_forbidden_dbus_calls(A11Y_SET, FlipAllowance())) == 1


def test_allowance_excuses_the_registered_test_connection_flip() -> None:
    assert find_forbidden_dbus_calls(A11Y_SET, allowance()) == []
    assert find_forbidden_dbus_calls(A11Y_SET.replace("true", "false"), allowance()) == []


@pytest.mark.parametrize(
    "text",
    [IS_ENABLED_SET, STRING_SET, OTHER_SENDER_SET, OTHER_DEST_SET],
    ids=["IsEnabled", "not-a-bool", "other-sender", "other-destination"],
)
def test_allowance_is_narrow(text: str) -> None:
    assert len(find_forbidden_dbus_calls(text, allowance())) == 1


def test_allowance_without_a_value_is_refused() -> None:
    truncated = "\n".join(A11Y_SET.splitlines()[:3]) + "\n"
    assert len(find_forbidden_dbus_calls(truncated, allowance())) == 1


def test_dconf_writes_are_excused_only_inside_the_window() -> None:
    flip = FlipAllowance()
    flip.begin(":1.50")
    inside = DCONF_WRITE.replace("time=1700000000.1", f"time={time.time() + 0.2}")
    assert find_forbidden_dbus_calls(inside, flip) == []
    flip.end()
    assert find_forbidden_dbus_calls(inside, flip) == []
    late = DCONF_WRITE.replace("time=1700000000.1", f"time={time.time() + 60}")
    assert len(find_forbidden_dbus_calls(late, flip)) == 1
    assert len(find_forbidden_dbus_calls(DCONF_WRITE, flip)) == 1  # long before the window
    assert len(find_forbidden_dbus_calls(DCONF_WRITE.replace("time=1700000000.1 ", ""), flip)) == 1
