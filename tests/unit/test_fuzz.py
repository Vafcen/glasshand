"""Fuzzing of the MCP inputs and of the parsers behind them (P4-02, hypothesis).

Two ways to run it:

* ``uv run pytest`` runs every target with a small, derandomised budget (a few seconds in total);
* ``GLASSHAND_FUZZ_SECONDS=3600 uv run pytest tests/unit/test_fuzz.py --no-cov`` loops over every
  target with fresh seeds until the time is up and prints how many examples each one ran. A
  failure prints the falsifying example and the ``reproduce_failure`` blob of hypothesis.

Targets: the six tools with arbitrary, near-valid and valid arguments (stateless, in front of
gates that are closed in turn), a stateful run of one ``App`` interleaved with desktop events
(``FuzzWorld`` in ``tests/fuzz.py`` judges every input call at the moment it happens), and the
parsers: configuration bytes, the journal protocol, the D-Bus body decoders and ``sanitize``.
"""

import asyncio
import contextlib
import itertools
import os
import tempfile
import time
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from dbus_fast import Variant
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)
from hypothesis.strategies import SearchStrategy
from tests.fuzz import (
    WINDOW_KINDS,
    FuzzWorld,
    Pools,
    batches,
    deep_values,
    geometries,
    hostile_text,
    json_values,
    tool_calls,
    tree_specs,
    truth_allowed,
)
from tests.unit.test_app import FIREFOX, GEDIT

from glasshand import doctor
from glasshand.a11y import sanitize as a11y_sanitize
from glasshand.a11y.actions import ElementOps
from glasshand.a11y.element import read_extents
from glasshand.config import Config, ConfigError, load_config, parse_config
from glasshand.errors import ErrorCode, GlasshandError, sanitize_message
from glasshand.guardian import journal
from glasshand.guardian.journal import JournalClient, JournalError, JournalServer
from glasshand.security.policy import WindowInfo
from glasshand.server.changes import sanitize
from glasshand.x11.connection import Geometry

FUZZ_SECONDS = float(os.environ.get("GLASSHAND_FUZZ_SECONDS") or 0)
"""Total time of the long run; ``0`` (unset) runs the small unit budget instead."""

STATS: Counter[str] = Counter()
"""Examples run per target (steps for the state machine), printed by the long run."""
_DEADLINE: list[float] = []
"""The long run's end (monotonic); a target that sees it passed stops generating work."""


def _expired() -> bool:
    return bool(_DEADLINE) and time.monotonic() > _DEADLINE[0]


def fuzz_settings(examples: int, *, long: bool, steps: int = 40) -> settings:
    """The hypothesis settings of a run: derandomised in the unit run, fresh seeds in the long."""
    return settings(
        max_examples=examples,
        deadline=None,
        derandomize=not long,
        database=None,
        suppress_health_check=list(HealthCheck),
        print_blob=True,
        report_multiple_bugs=False,
        stateful_step_count=steps,
    )


@dataclass(frozen=True)
class Target:
    """One fuzz target: ``run(examples, long, scratch_dir)``; budgets for both modes."""

    name: str
    run: Callable[[int, bool, Path], None]
    unit: int
    long: int


# --------------------------------------------------------------------------------------------
# Tools: arbitrary, near-valid and valid arguments in front of closed and open gates
# --------------------------------------------------------------------------------------------

_DIRS = itertools.count()
_FLAGS: tuple[dict[str, Any], ...] = (
    {},
    {},
    {},
    {"stopped": True},
    {"locked": True},
    {"active": True},
    {"down": ErrorCode.A11Y_UNAVAILABLE},
    {"down": ErrorCode.TIMEOUT},
    {"stop_file": True},
    {"broken": True},
    {"cover": True},
    {"modal": True},
)


def _fresh_world(base: Path, flags: dict[str, Any]) -> FuzzWorld:
    world = FuzzWorld(base / f"w{next(_DIRS)}")
    world.populate()
    world.guardian.stopped = flags.get("stopped", False)
    world.guardian.broken = flags.get("broken", False)
    world.guardian.active = flags.get("active", False)
    world.locked = flags.get("locked", False)
    world.a11y_down = flags.get("down")
    if flags.get("stop_file"):
        world.ev_stop_file()
    if flags.get("cover"):
        world.ev_cover(on=True)
    if flags.get("modal"):
        world.ev_modal(on=True)
    return world


def _window_pools(world: FuzzWorld) -> Pools:
    rects = tuple(
        (w.outer.x, w.outer.y, w.outer.width, w.outer.height) for w in world.desktop.stacked
    )
    return Pools(
        windows=tuple(w.id for w in world.desktop.stacked),
        elements=tuple(world.known_ids) or Pools().elements,
        rects=rects or Pools().rects,
    )


def _exercise(base: Path, calls: list[Any], flags: dict[str, Any]) -> None:
    world = _fresh_world(base, flags)
    try:
        for name, arguments in calls:
            world.clock.now += 1.0
            world.call(name, arguments)
        assert not world.violations, "\n".join(world.violations)
    finally:
        world.close()


_POPULATED = Pools(
    windows=("w1", "w2", "w3", "w4"),
    elements=tuple(f"e{i}" for i in (1, 2, 3, 4, 5, 6, 8, 12, 14, 20)),
    rects=(
        (100, 100, 800, 600),
        (1000, 100, 800, 600),
        (1500, 300, 600, 400),
        (100, 800, 300, 200),
    ),
)


def run_tools(examples: int, long: bool, base: Path) -> None:
    @fuzz_settings(examples, long=long)
    @given(
        calls=st.lists(tool_calls(_POPULATED), min_size=1, max_size=3),
        flags=st.sampled_from(_FLAGS),
    )
    def check(calls: list[Any], flags: dict[str, Any]) -> None:
        if not _expired():
            STATS["tools"] += 1
            _exercise(base, calls, flags)

    check()


def run_batches(examples: int, long: bool, base: Path) -> None:
    @fuzz_settings(examples, long=long)
    @given(
        calls=st.lists(batches(_POPULATED).map(lambda b: ("act", b)), min_size=1, max_size=3),
        flags=st.sampled_from(_FLAGS),
    )
    def check(calls: list[Any], flags: dict[str, Any]) -> None:
        if not _expired():
            STATS["batches"] += 1
            _exercise(base, calls, flags)

    check()


# --------------------------------------------------------------------------------------------
# The state machine: one App, calls interleaved with events
# --------------------------------------------------------------------------------------------


@lru_cache(maxsize=512)
def _calls(pools: Pools) -> SearchStrategy[Any]:
    return tool_calls(pools)


class DesktopMachine(RuleBasedStateMachine):
    """One ``App`` over a desktop that changes under it; ``FuzzWorld`` judges every input."""

    def __init__(self) -> None:
        super().__init__()
        self.base = Path(tempfile.mkdtemp(prefix="glasshand-fuzz-"))
        self.world = FuzzWorld(self.base)
        self.world.populate()
        STATS["machines"] += 1

    def teardown(self) -> None:
        self.world.close()

    @invariant()
    def nothing_forbidden_happened(self) -> None:
        assert not self.world.violations, "\n".join(self.world.violations)

    # -- calls (several rules: hypothesis cannot weight one, and calls are the point) ---------

    def make_call(self, data: st.DataObject, pause: float) -> None:
        if _expired():
            return
        STATS["steps"] += 1
        name, arguments = data.draw(_calls(_window_pools(self.world)))
        self.world.clock.now += pause

        self.world.call(name, arguments)

    # -- events between calls -----------------------------------------------------------------

    @rule()
    def guardian_stop(self) -> None:
        self.world.ev_stop()

    @rule()
    def stop_file(self) -> None:
        self.world.ev_stop_file()

    @rule()
    def guardian_unreachable(self) -> None:
        self.world.ev_guardian_down()

    @precondition(lambda self: self.world.sticky_stop)
    @rule()
    def forget_the_stop(self) -> None:
        self.world.ev_clear_stop()

    @rule(active=st.booleans())
    def user_activity(self, active: bool) -> None:
        self.world.ev_user(active)

    @rule(locked=st.booleans())
    def screen_lock(self, locked: bool) -> None:
        self.world.ev_lock(locked)

    @rule(on=st.booleans())
    def cover(self, on: bool) -> None:
        self.world.ev_cover(on)

    @rule(on=st.booleans())
    def shell_modal(self, on: bool) -> None:
        self.world.ev_modal(on)

    @rule(seconds=st.sampled_from([0.1, 1.0, 5.0, 60.0]))
    def advance_clock(self, seconds: float) -> None:
        self.world.clock.now += seconds

    @rule(
        code=st.sampled_from(
            [None, None, ErrorCode.A11Y_UNAVAILABLE, ErrorCode.TIMEOUT, ErrorCode.STALE_ID]
        ),
        cost=st.sampled_from([0.0, 0.0, 0.5, 4.0]),
    )
    def accessibility(self, code: ErrorCode | None, cost: float) -> None:
        self.world.ev_a11y(code)
        self.world.read_cost = cost

    @rule(data=st.data())
    def focus_moves(self, data: st.DataObject) -> None:
        ids = [w.id for w in self.world.desktop.stacked]
        self.world.ev_focus(data.draw(st.sampled_from([None, *ids, "w999"])))

    @rule(
        kind=st.sampled_from(WINDOW_KINDS),
        geometry=geometries,
        title=hostile_text,
        specs=tree_specs,
        focus=st.booleans(),
    )
    def window_opens(
        self, kind: str, geometry: Geometry, title: str, specs: Any, *, focus: bool
    ) -> None:
        window = self.world.add_window(kind, geometry, title, focus=focus)
        if truth_allowed(window) or kind in {"vault", "pinentry"}:
            self.world.install_tree(window.id, specs)

    @rule(data=st.data())
    def window_closes(self, data: st.DataObject) -> None:
        ids = [w.id for w in self.world.desktop.stacked]
        if ids:
            self.world.ev_close(data.draw(st.sampled_from(ids)))

    @rule(data=st.data())
    def window_raised(self, data: st.DataObject) -> None:
        ids = [w.id for w in self.world.desktop.stacked]
        if ids:
            self.world.ev_raise(data.draw(st.sampled_from(ids)))

    @rule(data=st.data(), geometry=geometries)
    def window_moves(self, data: st.DataObject, geometry: Geometry) -> None:
        ids = [w.id for w in self.world.desktop.stacked]
        if ids:
            self.world.ev_move(data.draw(st.sampled_from(ids)), geometry)

    @rule(data=st.data(), specs=tree_specs)
    def tree_changes(self, data: st.DataObject, specs: Any) -> None:
        ids = [w.id for w in self.world.desktop.stacked]
        if ids:
            self.world.install_tree(data.draw(st.sampled_from(ids)), specs)

    # -- events in the middle of a later call -------------------------------------------------

    @rule(data=st.data(), after=st.integers(1, 6))
    def arm_event(self, data: st.DataObject, after: int) -> None:
        """Schedule an event for a hook of some later call (see ``FuzzWorld.arm``)."""
        world = self.world
        ids = [w.id for w in world.desktop.stacked]
        pick = data.draw(st.sampled_from(ids)) if ids else "w1"
        specs = data.draw(tree_specs)
        choice = data.draw(st.integers(0, 13))
        events: list[tuple[str, Callable[[], None]]] = [
            ("guardian", world.ev_stop),
            ("guardian", lambda: world.ev_user(True)),
            ("guardian", lambda: world.ev_user(False)),
            ("guardian", world.ev_guardian_down),
            ("lock", lambda: world.ev_lock(True)),
            ("lock", lambda: world.ev_lock(False)),
            ("windows", lambda: world.ev_focus(pick)),
            ("windows", lambda: world.ev_focus(None)),
            ("windows", lambda: world.ev_close(pick)),
            ("windows", lambda: world.ev_raise(pick)),
            ("windows", lambda: world.ev_cover(True)),
            ("windows", lambda: world.ev_modal(True)),
            ("tree", lambda: world.install_tree(pick, specs)),
            ("tree", lambda: world.ev_a11y(ErrorCode.A11Y_UNAVAILABLE)),
        ]
        hook, fire = events[choice]
        world.arm(hook, after, fire)


def _call_rule(index: int) -> Any:
    def call(self: DesktopMachine, data: st.DataObject, pause: float) -> None:
        self.make_call(data, pause)

    call.__name__ = f"call_{index}"
    return rule(data=st.data(), pause=st.sampled_from([0.0, 0.05, 0.5, 2.0, 10.0]))(call)


for _index in range(10):
    setattr(DesktopMachine, f"call_{_index}", _call_rule(_index))


def run_machine(examples: int, long: bool, base: Path) -> None:
    del base  # the machine makes its own scratch directories
    run_state_machine_as_test(DesktopMachine, settings=fuzz_settings(examples, long=long, steps=35))


# --------------------------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------------------------

_CONFIG_FRAGMENTS = [
    b"[apps.gedit]\n", b'wm_class = "gedit"\n', b'exe = "/usr/bin/gedit"\n',
    b'launch = ["/usr/bin/gedit"]\n', b"type_without_a11y = true\n", b"type_without_a11y = 1\n",
    b"[apps.xterm]\n", b'wm_class = "xterm"\nexe = "/usr/bin/xterm"\nlaunch = ["/usr/bin/xterm"]\n',
    b"[limits]\n", b"act_per_s = 1e999\n", b"act_per_s = nan\n", b"act_per_s = -inf\n",
    b"act_burst = 99999999999999999999\n", b"steps_per_batch = 0\n", b"steps_per_batch = 1.5\n",
    b"[hotkeys]\n", b'stop = ["ctrl+alt+shift+Pause"]\n', b"stop = []\n", b'stop = ["\\u0000"]\n',
    b"[policy]\n", b'extra_forbidden_chords = ["ctrl+q", ""]\n',
    b'extra_sensitive_patterns = ["("]\n', b'extra_sensitive_patterns = ["(a*)*b"]\n',
    b'extra_sensitive_patterns = ["\\\\"]\n', b"x = 1\n", b"[[apps]]\n", b"apps = 1\n",
    b'wm_class = ""\n', b'exe = "relative"\n', b'launch = []\n', b'launch = "x"\n',
]  # fmt: skip

_config_bytes: SearchStrategy[bytes] = st.one_of(
    st.binary(max_size=300),
    st.lists(
        st.one_of(st.sampled_from(_CONFIG_FRAGMENTS), st.binary(max_size=16)), max_size=12
    ).map(b"".join),
    st.integers(1, 4000).flatmap(
        lambda n: st.sampled_from(
            [b"a = " + b"[" * n, b"a = " + b"{a=" * n, b"[" * n, b"a=" + b"[[" * n]
        )
    ),
    st.text(max_size=200).map(lambda t: t.encode("utf-8", errors="surrogatepass")),
)


def run_config(examples: int, long: bool, base: Path) -> None:
    folder = base / "config"
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / "config.toml"

    @fuzz_settings(examples, long=long)
    @given(raw=_config_bytes)
    def from_bytes(raw: bytes) -> None:
        STATS["config"] += 1
        path.write_bytes(raw)
        path.chmod(0o600)
        with contextlib.suppress(ConfigError):
            load_config(path)

    @fuzz_settings(examples, long=long)
    @given(data=st.dictionaries(hostile_text, st.one_of(json_values, deep_values), max_size=5))
    def from_mapping(data: dict[str, Any]) -> None:
        STATS["config"] += 1
        with contextlib.suppress(ConfigError):
            parse_config(data)

    from_bytes()
    from_mapping()


_JOURNAL_LINES = [
    b"DOWN key 38\n", b"UP key 38\n", b"DOWN button 1\n", b"UP button 7\n", b"STATE\n",
    b"DOWN key 0\n", b"DOWN key 256\n", b"DOWN key 038\n", b"DOWN  key 38\n", b"down key 38\n",
    b"DOWN key 38", b"\n", b"\r\n", b"STATE \n", b"STATE\r\n", b"UP button 8\n", b"DOWN key -1\n",
    b"DOWN key 3\xff\n", b"DOWN key \xd9\xa3\n", b"\x00\n", b"DOWN key 99999999999999999999\n",
]  # fmt: skip


class _Conn:
    """A socket stand-in: records what is sent, answers ``recv`` from a script."""

    def __init__(self, script: list[bytes] | None = None) -> None:
        self.sent: list[bytes] = []
        self.script = list(script or [])
        self.closed = False

    def recv(self, bufsize: int, /) -> bytes:
        if not self.script:
            raise TimeoutError
        return self.script.pop(0)[:bufsize]

    def sendall(self, data: bytes, /) -> None:
        self.sent.append(data)

    def settimeout(self, value: float | None, /) -> None:
        del value

    def close(self) -> None:
        self.closed = True


def run_journal(examples: int, long: bool, base: Path) -> None:
    folder = base / "journal"
    folder.mkdir(exist_ok=True)
    chunks = st.lists(
        st.one_of(st.sampled_from(_JOURNAL_LINES), st.binary(max_size=40)), max_size=10
    )

    @fuzz_settings(examples, long=long)
    @given(chunks=chunks)
    def server(chunks: list[bytes]) -> None:
        STATS["journal"] += 1
        conn = _Conn()
        released: list[frozenset[Any]] = []
        guardian = JournalServer(conn, folder / "held.json", released.append)
        for chunk in chunks:
            guardian.feed(chunk)
        replies = b"".join(conn.sent)
        for line in replies.split(b"\n")[:-1]:
            assert line == b"OK" or line.startswith((b"ERR ", b"STATE ")), line
        for item in guardian.held:
            assert journal.valid_code(item.kind, item.code)
        if guardian.closed:
            assert guardian.held == frozenset()
            guardian.feed(b"DOWN key 38\n")
            assert guardian.held == frozenset()

    @fuzz_settings(examples, long=long)
    @given(replies=chunks)
    def client(replies: list[bytes]) -> None:
        STATS["journal"] += 1
        clock = itertools.count(0.0, 0.1)
        conn = _Conn(replies)
        guardian = JournalClient(conn, ack_timeout_ms=500, clock=lambda: next(clock))
        for action in (
            lambda: guardian.down_key(38),
            guardian.state,
            lambda: guardian.up_button(1),
            guardian.state,
        ):
            with contextlib.suppress(JournalError):
                action()

    @fuzz_settings(examples, long=long)
    @given(raw=st.one_of(st.binary(max_size=200), st.text(max_size=100).map(str.encode)))
    def mirror(raw: bytes) -> None:
        STATS["journal"] += 1
        path = folder / "mirror.json"
        path.write_bytes(raw)
        state = journal.read_mirror(path)
        assert all(journal.valid_code("key", code) for code in state.keys)
        assert all(journal.valid_code("button", code) for code in state.buttons)

    server()
    client()
    mirror()


_variants: SearchStrategy[Any] = st.one_of(
    st.builds(Variant, st.just("s"), hostile_text),
    st.builds(Variant, st.just("i"), st.integers(-(2**31), 2**31 - 1)),
    st.builds(Variant, st.just("b"), st.booleans()),
    st.builds(Variant, st.just("as"), st.lists(hostile_text, max_size=3)),
    st.builds(lambda v: SimpleNamespace(value=v), json_values),
)
_body_items: SearchStrategy[Any] = st.one_of(
    json_values,
    _variants,
    st.lists(st.integers(-(2**40), 2**40), max_size=3),
    st.lists(st.integers(-5, 5), min_size=4, max_size=4),
    st.tuples(st.integers(-5, 5), st.integers(-5, 5), st.integers(-5, 5), st.integers(-5, 5)),
    st.lists(st.sampled_from(["org.a11y.atspi.Action", "Text", 3, None]), max_size=4),
)
_bodies: SearchStrategy[Any] = st.one_of(
    st.lists(_body_items, max_size=3),
    st.builds(GlasshandError, st.sampled_from(list(ErrorCode)), hostile_text),
)


class _ScriptedBus:
    """A ``TreeBus`` that answers every call from a script of bodies (cycling) or errors."""

    def __init__(self, script: list[Any]) -> None:
        self._script = itertools.cycle(script or [[]])

    async def call(  # noqa: PLR0913, PLR0917 - mirrors A11yBus.call
        self,
        dest: str,
        path: str,
        iface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
    ) -> list[Any]:
        del dest, path, iface, member, signature, body
        answer = next(self._script)
        if isinstance(answer, GlasshandError):
            raise answer
        return list(answer)

    async def applications(self) -> list[Any]:
        return []


def run_decoders(examples: int, long: bool, base: Path) -> None:
    del base

    @fuzz_settings(examples, long=long)
    @given(script=st.lists(_bodies, min_size=1, max_size=4), text=hostile_text)
    def check(script: list[Any], text: str) -> None:
        STATS["decoders"] += 1
        bus = _ScriptedBus(script)
        ops = ElementOps(bus)
        ref = (":1.9", "/x")

        async def go() -> None:
            for action in (
                lambda: ops.facts(ref),
                lambda: ops.do_default_action(ref),
                lambda: ops.grab_focus(ref),
                lambda: ops.insert_text(ref, text or "x"),
                lambda: ops.insert_text(ref, "abc"),
                lambda: read_extents(bus, ref, relative=False),
                lambda: read_extents(bus, ref, relative=True),
            ):
                with contextlib.suppress(GlasshandError):
                    await action()

        asyncio.run(go())

    check()


_SANITIZERS: tuple[tuple[str, Callable[[str, int], str]], ...] = (
    ("clean", a11y_sanitize.clean),
    ("changes.sanitize", sanitize),
    ("untrusted", a11y_sanitize.untrusted),
    ("untrusted multiline", lambda t, n: a11y_sanitize.untrusted(t, n, multiline=True)),
)


def _assert_one_safe_line(name: str, out: str) -> None:
    for char in out:
        category = unicodedata.category(char)
        assert category[0] != "C" and category not in {"Zl", "Zp"}, (name, out, char)
        assert char not in '"\\', (name, out)
    assert "  " not in out, (name, out)
    assert out == out.strip(), (name, out)


def run_sanitize(examples: int, long: bool, base: Path) -> None:
    del base

    @fuzz_settings(examples, long=long)
    @given(text=hostile_text, limit=st.integers(-3, 300))
    def check(text: str, limit: int) -> None:
        STATS["sanitize"] += 1
        for name, function in _SANITIZERS:
            out = function(text, limit)
            assert len(out) <= max(limit, 0), (name, limit, out)
            _assert_one_safe_line(name, out)
            if name.startswith("untrusted"):
                assert not out.startswith("#"), out
                assert not (out[:1].lower() in {"e", "w", "s"} and out[1:2].isnumeric()), out
        message = sanitize_message(text)
        assert message.isprintable() and "\n" not in message
        assert 0 < len(message) <= 200
        assert a11y_sanitize.untrusted_name(text) == a11y_sanitize.untrusted(text, 60)
        assert len(a11y_sanitize.untrusted_value(text)) <= a11y_sanitize.VALUE_LIMIT
        assert "\n" not in a11y_sanitize.untrusted_value(text)

    check()


def run_doctor(examples: int, long: bool, base: Path) -> None:
    del base
    config = Config(apps=(GEDIT, FIREFOX))

    @fuzz_settings(examples, long=long)
    @given(
        info=st.builds(
            WindowInfo,
            hostile_text,
            hostile_text,
            st.one_of(st.none(), hostile_text, st.sampled_from(["/usr/bin/gedit"])),
            st.one_of(st.none(), st.integers(-5, 2**40)),
            st.one_of(st.none(), st.integers(-5, 2**40)),
            st.booleans(),
        )
    )
    def check(info: WindowInfo) -> None:
        STATS["doctor"] += 1
        line = doctor._window_line(info, config)
        assert "\n" not in line and "\r" not in line, line
        assert all(unicodedata.category(c)[0] != "C" for c in line), line
        assert len(line) < 2 * 4096 + 200, len(line)  # two texts of the doctor's 4096 limit

    check()


TARGETS: tuple[Target, ...] = (
    Target("tools", run_tools, 150, 400),
    Target("batches", run_batches, 150, 400),
    Target("state machine", run_machine, 35, 150),
    Target("config", run_config, 150, 1500),
    Target("journal", run_journal, 120, 1500),
    Target("decoders", run_decoders, 250, 3000),
    Target("sanitize", run_sanitize, 400, 5000),
    Target("doctor", run_doctor, 200, 3000),
)


@pytest.mark.parametrize("target", TARGETS, ids=lambda t: t.name)
def test_fuzz_target(target: Target, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    target.run(target.unit, False, tmp_path)


@pytest.mark.skipif(FUZZ_SECONDS <= 0, reason="set GLASSHAND_FUZZ_SECONDS to fuzz for that long")
def test_fuzz_for_a_while(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Loop over every target with fresh seeds until ``GLASSHAND_FUZZ_SECONDS`` have passed."""
    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    started = time.monotonic()
    _DEADLINE[:] = [started + FUZZ_SECONDS]
    rounds = 0
    try:
        while not _expired():
            rounds += 1
            for target in TARGETS:
                if _expired():
                    break
                target.run(target.long, True, tmp_path)
            with capsys.disabled():
                elapsed = time.monotonic() - started
                print(f"\nfuzz round {rounds}, {elapsed:.0f} s: {dict(STATS)}", flush=True)
    finally:
        _DEADLINE.clear()
    with capsys.disabled():
        total = sum(STATS.values())
        print(f"\nfuzzed {time.monotonic() - started:.0f} s, {total} examples: {dict(STATS)}")


# --------------------------------------------------------------------------------------------
# Regressions: one test per bug the fuzzing found, with its smallest example
# --------------------------------------------------------------------------------------------


def test_regression_deeply_nested_config_is_a_config_error(tmp_path: Path) -> None:
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    path = folder / "config.toml"
    path.write_bytes(b"a=" + b"[" * 600)
    path.chmod(0o600)
    with pytest.raises(ConfigError, match="nested too deeply"):
        load_config(path)


@pytest.mark.parametrize("script", [[[]], [["no", "words"]], [[None]], [[[1.5]]], [[[True]]]])
def test_regression_unreadable_state_replies_are_errors(script: list[Any]) -> None:
    """``GetState`` answered with an empty or oddly typed body used to raise IndexError."""
    bus = _ScriptedBus(script)

    async def go() -> None:
        with pytest.raises(GlasshandError) as info:
            await ElementOps(bus).facts((":1.9", "/x"))
        assert info.value.code is ErrorCode.A11Y_UNAVAILABLE
        with pytest.raises(GlasshandError):
            await read_extents(bus, (":1.9", "/x"))

    asyncio.run(go())


def test_regression_unreadable_interfaces_reply_is_an_error() -> None:
    bus = _ScriptedBus([[[0]], []])

    async def go() -> None:
        with pytest.raises(GlasshandError) as info:
            await ElementOps(bus).facts((":1.9", "/x"))
        assert info.value.code is ErrorCode.A11Y_UNAVAILABLE

    asyncio.run(go())


def test_regression_lone_surrogate_is_not_inserted() -> None:
    """``type`` ``"\\ud800"`` into an element used to raise UnicodeEncodeError (INTERNAL)."""
    bus = _ScriptedBus([[1]])

    async def go() -> None:
        with pytest.raises(GlasshandError) as info:
            await ElementOps(bus).insert_text((":1.9", "/x"), "\ud800")
        assert info.value.code is ErrorCode.UNMAPPABLE_CHAR

    asyncio.run(go())


@pytest.mark.parametrize("button", [[], {}, [1], {"left": 1}, None, 1, True])
def test_regression_unhashable_click_button_is_invalid_args(tmp_path: Path, button: Any) -> None:
    world = FuzzWorld(tmp_path / "button")
    try:
        world.populate()
        result = world.call("act", {"steps": [{"click": [50, 50], "button": button}]})
        assert result.is_error
        assert "INVALID_ARGS" in _text(result)
        assert world.mouse.calls == []
        assert not world.violations
    finally:
        world.close()


def _text(result: Any) -> str:
    return str(result.content[0].text)


def test_regression_clicks_never_reach_a_sensitive_window(tmp_path: Path) -> None:
    """A shell-modal window on the allowlist (a prompt of an allowed app) was clicked."""
    world = FuzzWorld(tmp_path / "vault")
    try:
        world.populate()
        vault = next(w for w in world.desktop.stacked if w.info.is_shell_modal)
        point = [vault.geometry.x // 2 + 10, vault.geometry.y // 2 + 10]  # screenshot space x2
        for step in (
            {"click": point},
            {"scroll": "down", "at": point},
            {"drag": [point, point]},
        ):
            world.clock.now += 1
            text = _text(world.call("act", {"steps": [step], "return": "none"}))
            assert "PASSWORD_FIELD" in text, text
        assert world.mouse.calls == []
        assert not world.violations
    finally:
        world.close()
