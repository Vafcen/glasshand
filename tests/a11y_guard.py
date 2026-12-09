"""Pure helpers for the accessibility guard tests (QUALITY.md section 4.2, O1-O4).

Nothing here talks to D-Bus, gsettings or X: the helpers parse text, scan files and read
``/proc``, so the unit tests can run anywhere. The gated session fixtures that feed them
real data live in ``tests/conftest.py``.
"""

import difflib
import re
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

# O1: strings that must never appear in the source tree. ``ScreenReaderEnabled`` is the one
# documented exception below.
FORBIDDEN_SOURCE_PATTERNS: dict[str, re.Pattern[str]] = {
    "screen-reader-enabled": re.compile(r"screen-reader-enabled", re.IGNORECASE),
    "toolkit-accessibility": re.compile(r"toolkit-accessibility", re.IGNORECASE),
    "ScreenReaderEnabled": re.compile(r"ScreenReaderEnabled", re.IGNORECASE),
    "gsettings": re.compile(r"gsettings", re.IGNORECASE),
    "dconf": re.compile(r"dconf", re.IGNORECASE),
    "orca": re.compile(r"\borca\b", re.IGNORECASE),
    "import gi": re.compile(r"\bimport\s+gi\b"),
    "from gi": re.compile(r"\bfrom\s+gi\b"),
}

# THREAT_MODEL.md 5.2: the read-only tripwire may name ScreenReaderEnabled in this one module.
# The Set-free guarantee of that module is checked by the dynamic guard (O2).
SOURCE_EXEMPTIONS: dict[str, frozenset[str]] = {
    "glasshand/a11y/bus.py": frozenset({"ScreenReaderEnabled"}),
}

# O2: what the session-bus monitor must never see.
DCONF_WRITER_INTERFACE = "ca.desrt.dconf.Writer"
A11Y_STATUS_INTERFACE = "org.a11y.Status"
PROPERTIES_INTERFACE = "org.freedesktop.DBus.Properties"

DBUS_MONITOR_MATCH_RULES: tuple[str, ...] = (
    f"type='method_call',interface='{DCONF_WRITER_INTERFACE}'",
    f"type='method_call',interface='{PROPERTIES_INTERFACE}',member='Set'",
)

# O3: schemas whose settings are snapshotted.
A11Y_SCHEMA_PREFIX = "org.gnome.desktop.a11y"
INTERFACE_SCHEMA = "org.gnome.desktop.interface"


def scan_source_tree(root: Path) -> list[str]:
    """Return ``path:line: <rule>`` for every forbidden string in files under ``root`` (O1)."""
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        relative = path.relative_to(root).as_posix()
        exempt = next(
            (rules for suffix, rules in SOURCE_EXEMPTIONS.items() if relative.endswith(suffix)),
            frozenset[str](),
        )
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in FORBIDDEN_SOURCE_PATTERNS.items():
                if rule not in exempt and pattern.search(line):
                    findings.append(f"{relative}:{number}: {rule}")
    return findings


_SET_MEMBER = re.compile(r"\bmember=Set\b")
_SENDER = re.compile(r"\bsender=(\S+)")
_DESTINATION = re.compile(r"\bdestination=(\S+)")
_TIME = re.compile(r"\btime=([0-9.]+)")
_BOOLEAN_VARIANT = re.compile(r"variant\s+boolean (?:true|false)")

_DCONF_GRACE_BEFORE_S = 0.5
_DCONF_GRACE_AFTER_S = 2.0


class FlipAllowance:
    """The one narrow exception to O2: the O5 test flips ``ScreenReaderEnabled`` itself.

    O5 must change the property from *outside* the bridge, so the guard would flag the test's own
    ``Properties.Set``. This object is the only way to excuse it, and it excuses exactly:

    * a ``Properties.Set`` of ``org.a11y.Status`` / ``ScreenReaderEnabled`` (a boolean, never
      ``IsEnabled``) sent to ``org.a11y.Bus`` by a connection the test registered with
      ``begin`` (a D-Bus unique name, so the bridge, which has another one, is never covered);
    * ``ca.desrt.dconf.Writer`` calls timestamped inside the ``begin``..``end`` window (plus a
      short grace), because ``at-spi-bus-launcher`` persists that setting. O3 still demands that
      the settings are identical after the suite, so the test must put the value back.

    Everything else stays forbidden. The bridge never uses this object.
    """

    def __init__(self) -> None:
        self._senders: set[str] = set()
        self._windows: list[list[float]] = []

    def begin(self, unique_name: str) -> None:
        """The test is about to send its own ``Set`` from the connection ``unique_name``."""
        self._senders.add(unique_name)
        self._windows.append([time.time() - _DCONF_GRACE_BEFORE_S, float("inf")])

    def end(self) -> None:
        """The test restored the value; the dconf window closes shortly after now."""
        closing = time.time() + _DCONF_GRACE_AFTER_S
        for window in self._windows:
            window[1] = min(window[1], closing)

    def permits_set(self, header: str, body: list[str]) -> bool:
        """Whether this ``Properties.Set`` is the test's own ``ScreenReaderEnabled`` flip."""
        sender = _SENDER.search(header)
        destination = _DESTINATION.search(header)
        return (
            sender is not None
            and sender.group(1) in self._senders
            and destination is not None
            and destination.group(1) == "org.a11y.Bus"
            and body[:2] == [f'string "{A11Y_STATUS_INTERFACE}"', 'string "ScreenReaderEnabled"']
            and len(body) > 2
            and _BOOLEAN_VARIANT.fullmatch(body[2]) is not None
        )

    def permits_dconf_write(self, header: str) -> bool:
        """Whether this ``dconf`` Writer call falls inside a flip window."""
        stamp = _TIME.search(header)
        if stamp is None:
            return False
        when = float(stamp.group(1))
        return any(start <= when <= end for start, end in self._windows)


FLIP_ALLOWANCE = FlipAllowance()


def _messages(output: str) -> Iterator[tuple[str, list[str]]]:
    """Split ``dbus-monitor`` text into (header line, indented body lines) messages."""
    header: str | None = None
    body: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        if line[0].isspace():
            body.append(line.strip())
            continue
        if header is not None:
            yield header, body
        header, body = line, []
    if header is not None:
        yield header, body


def find_forbidden_dbus_calls(output: str, allowance: FlipAllowance | None = None) -> list[str]:
    """Return the headers of forbidden calls in ``dbus-monitor`` output (O2).

    Forbidden: any call on ``ca.desrt.dconf.Writer``, and any ``Properties.Set`` whose first
    argument (the interface name) is ``org.a11y.Status``, whatever the property. ``allowance``
    excuses only what ``FlipAllowance`` documents (the O5 test's own flip); ``None``
    excuses nothing.
    """
    found: list[str] = []
    for header, body in _messages(output):
        if not header.startswith("method call"):
            continue
        is_dconf_write = f"interface={DCONF_WRITER_INTERFACE}" in header
        is_a11y_set = (
            f"interface={PROPERTIES_INTERFACE}" in header
            and _SET_MEMBER.search(header) is not None
            and body[:1] == [f'string "{A11Y_STATUS_INTERFACE}"']
        )
        if allowance is not None and (
            (is_a11y_set and allowance.permits_set(header, body))
            or (is_dconf_write and allowance.permits_dconf_write(header))
        ):
            continue
        if is_dconf_write or is_a11y_set:
            found.append(header)
    return found


def diff_snapshots(before: str, after: str) -> list[str]:
    """Return unified-diff lines between two settings snapshots; empty when identical (O3)."""
    return list(
        difflib.unified_diff(
            before.splitlines(), after.splitlines(), "before", "after", lineterm="", n=0
        )
    )


def a11y_schemas(all_schemas: Iterable[str]) -> list[str]:
    """Select the schemas O3 snapshots from ``gsettings list-schemas`` output."""
    wanted = {
        name
        for name in (s.strip() for s in all_schemas)
        if name in {INTERFACE_SCHEMA, A11Y_SCHEMA_PREFIX}
        or name.startswith(A11Y_SCHEMA_PREFIX + ".")
    }
    return sorted(wanted)


def find_processes(name: str, proc_root: Path = Path("/proc")) -> list[int]:
    """Return PIDs whose ``comm`` equals ``name`` (O4). Read-only."""
    pids: list[int] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:  # the process exited meanwhile
            continue
        if comm == name:
            pids.append(int(entry.name))
    return sorted(pids)
