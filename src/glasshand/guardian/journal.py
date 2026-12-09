"""Held-key journal: worker/guardian socket protocol and the tmpfs mirror (DESIGN.md §1.1).

The worker announces every key or button *before* pressing it and after releasing it, over a
connected ``AF_UNIX`` socketpair. The guardian therefore always knows a superset of what is
held and can release it if the worker dies, hangs or is killed. This module is pure logic: it
never touches X11. The actual release is an injected callback.

Wire protocol (ASCII, one message per ``\\n``-terminated line, at most ``MAX_LINE_BYTES``
including the newline)::

    worker -> guardian   DOWN key <keycode>      keycode 8..255
                         UP key <keycode>
                         DOWN button <n>         button 1..7
                         UP button <n>
                         STATE                   ask for the guardian state
    guardian -> worker   OK
                         ERR <reason>
                         STATE <stopped> <active>  reply to STATE, each field 0 or 1

The guardian updates the mirror file *first* and sends ``OK`` only afterwards. Any protocol
error, EOF or explicit ``release_all()`` releases everything that is held.

``STATE`` is how the guardian's emergency stop and user-activity detection reach the worker. It
is a request like the others (the guardian never sends anything unsolicited, so a reply can
never be confused with an ack): the worker asks before every step and before every typed
character. ``stopped`` is latched by the guardian (hotkey or stop file) and never goes back to 0;
``active`` is 1 while physical user input was seen in the last 3 s.
"""

import contextlib
import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NamedTuple, Protocol

Kind = Literal["key", "button"]

MAX_LINE_BYTES = 32
"""Hard limit for one protocol line, newline included. The longest valid line is 14 bytes."""

KEYCODE_MIN = 8
KEYCODE_MAX = 255
BUTTON_MIN = 1
BUTTON_MAX = 7

DEFAULT_ACK_TIMEOUT_MS = 500
_SEND_TIMEOUT_S = 1.0
_RECV_CHUNK = 4096
_MAX_MIRROR_BYTES = 64 * 1024
_MIRROR_VERSION = 1
_MIRROR_NAME = "held-keys.json"

# Decimal without leading zeros, so each code has exactly one spelling.
_LINE_RE = re.compile(r"(DOWN|UP) (key|button) (0|[1-9][0-9]{0,2})")
_STATE_REQUEST = b"STATE"
_STATE_REPLY_RE = re.compile(rb"STATE ([01]) ([01])")


class JournalError(Exception):
    """The journal could not record an event; the caller must not press the key."""


class _ProtocolError(Exception):
    """A malformed or oversize line from the peer (the reason is sent back as ``ERR``)."""


class Item(NamedTuple):
    """One held key or button."""

    kind: Kind
    code: int


class GuardianState(NamedTuple):
    """The guardian's view of the session, as answered to ``STATE``."""

    stopped: bool
    """An emergency stop was seen (latched: never goes back to ``False``)."""
    user_active: bool
    """Physical user input was seen in the last 3 s."""


IDLE_STATE = GuardianState(stopped=False, user_active=False)


def valid_code(kind: Kind, code: int) -> bool:
    """Return whether ``code`` is in the allowed range for ``kind``."""
    if kind == "key":
        return KEYCODE_MIN <= code <= KEYCODE_MAX
    return BUTTON_MIN <= code <= BUTTON_MAX


class Connection(Protocol):
    """The part of a connected socket this module uses (a real ``socket`` satisfies it)."""

    def recv(self, bufsize: int, /) -> bytes: ...
    def sendall(self, data: bytes, /) -> None: ...
    def settimeout(self, value: float | None, /) -> None: ...
    def close(self) -> None: ...


# ---------------------------------------------------------------------------
# Mirror file
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MirrorState:
    """What ``read_mirror`` found.

    ``corrupt`` is true when the file exists but cannot be trusted (or cannot be read). The
    caller must then release every modifier and mouse buttons 1-3, since the lists are unknown.
    A missing file is not corrupt: nothing was held.
    """

    keys: frozenset[int]
    buttons: frozenset[int]
    corrupt: bool = False


def default_mirror_path(environ: dict[str, str] | None = None) -> Path:
    """Return ``$XDG_RUNTIME_DIR/glasshand/held-keys.json``; raise if the variable is unusable."""
    env = os.environ if environ is None else environ
    runtime = env.get("XDG_RUNTIME_DIR", "")
    if not runtime or not os.path.isabs(runtime):
        raise JournalError("XDG_RUNTIME_DIR is not set to an absolute path")
    return Path(runtime) / "glasshand" / _MIRROR_NAME


def _encode_mirror(items: frozenset[Item]) -> bytes:
    doc = {
        "version": _MIRROR_VERSION,
        "keys": sorted(i.code for i in items if i.kind == "key"),
        "buttons": sorted(i.code for i in items if i.kind == "button"),
    }
    return json.dumps(doc, separators=(",", ":")).encode("ascii") + b"\n"


def write_mirror(path: Path, items: frozenset[Item]) -> None:
    """Atomically write the mirror: temp file in the same directory, fsync, ``os.replace``.

    The directory is created with mode 0700 and the file is 0600. Raises ``OSError`` on failure.
    """
    directory = path.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".held-keys.", suffix=".tmp")
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(_encode_mirror(items))
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _codes(value: object, kind: Kind) -> frozenset[int] | None:
    if not isinstance(value, list):
        return None
    out: set[int] = set()
    for code in value:
        # bool is an int subclass; reject it explicitly.
        if type(code) is not int or not valid_code(kind, code):
            return None
        out.add(code)
    return frozenset(out)


def _parse_mirror(raw: bytes) -> MirrorState | None:
    """Parse mirror bytes; None when they are not a valid mirror document."""
    if len(raw) > _MAX_MIRROR_BYTES:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:  # includes UnicodeDecodeError and JSONDecodeError
        return None
    if not isinstance(doc, dict) or doc.get("version") != _MIRROR_VERSION:
        return None
    keys = _codes(doc.get("keys"), "key")
    buttons = _codes(doc.get("buttons"), "button")
    if keys is None or buttons is None:
        return None
    return MirrorState(keys, buttons)


def read_mirror(path: Path) -> MirrorState:
    """Read the mirror for startup cleanup.

    Missing file: empty, not corrupt. Unreadable, oversize, undecodable or structurally wrong
    file: empty with ``corrupt=True`` ("release all modifiers" semantics for the caller).
    """
    corrupt = MirrorState(frozenset(), frozenset(), corrupt=True)
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_MIRROR_BYTES + 1)
    except FileNotFoundError:
        return MirrorState(frozenset(), frozenset())
    except OSError:
        return corrupt
    return _parse_mirror(raw) or corrupt


# ---------------------------------------------------------------------------
# Guardian side
# ---------------------------------------------------------------------------


def _parse_line(line: bytes) -> tuple[bool, Item]:
    """Parse one line (without newline) into ``(is_down, item)`` or raise ``_ProtocolError``."""
    try:
        text = line.decode("ascii")
    except UnicodeDecodeError:
        raise _ProtocolError("non-ascii") from None
    match = _LINE_RE.fullmatch(text)
    if match is None:
        raise _ProtocolError("malformed")
    direction, kind_text, number = match.groups()
    kind: Kind = "key" if kind_text == "key" else "button"
    code = int(number)
    if not valid_code(kind, code):
        raise _ProtocolError("range")
    return direction == "DOWN", Item(kind, code)


class JournalServer:
    """Guardian end of the journal: framing, held set, mirror and release.

    ``release`` receives the full held set and must release it on X; if it raises, the held
    set and the mirror are kept (so the failure is retried later and survives a crash) and the
    exception propagates. ``clock`` is a monotonic clock in seconds. ``state`` answers ``STATE``
    requests (default: never stopped, never active).
    """

    def __init__(
        self,
        conn: Connection,
        mirror_path: Path,
        release: Callable[[frozenset[Item]], None],
        clock: Callable[[], float] = time.monotonic,
        state: Callable[[], GuardianState] = lambda: IDLE_STATE,
    ) -> None:
        self._conn = conn
        self._mirror_path = mirror_path
        self._release = release
        self._clock = clock
        self._state = state
        self._held: dict[Item, float] = {}
        self._buffer = bytearray()
        self._closed = False
        # Bound the time a worker that never reads can block the guardian on a reply.
        conn.settimeout(_SEND_TIMEOUT_S)

    @property
    def closed(self) -> bool:
        """True once EOF, a protocol error or a send failure ended the session."""
        return self._closed

    @property
    def held(self) -> frozenset[Item]:
        """The items currently journaled as held."""
        return frozenset(self._held)

    def overdue(self, now: float, max_hold_ms: float) -> frozenset[Item]:
        """Items that went down more than ``max_hold_ms`` before ``now`` (same clock)."""
        limit = max_hold_ms / 1000.0
        return frozenset(item for item, since in self._held.items() if now - since > limit)

    def release_all(self) -> None:
        """Release everything held through the callback, then clear the set and the mirror."""
        held = frozenset(self._held)
        if held:
            self._release(held)
        self._held.clear()
        # Clear the mirror last: if the process dies before this, the next start still
        # releases the keys (releasing a key that is not down is harmless).
        # Nothing is left to release; a stale mirror only causes a harmless release later.
        with contextlib.suppress(OSError):
            write_mirror(self._mirror_path, frozenset())

    def on_readable(self) -> bool:
        """Read once from the socket and process it. Returns False when the session ended.

        Call when ``select`` reports the socket readable. EOF or a read error releases all.
        """
        if self._closed:
            return False
        try:
            data = self._conn.recv(_RECV_CHUNK)
        except TimeoutError:
            return True
        except OSError:
            data = b""
        if not data:
            self._finish()
            return False
        self.feed(data)
        return not self._closed

    def serve_forever(self) -> None:
        """Process the socket until the session ends (blocking helper for simple callers)."""
        while self.on_readable():
            pass

    def feed(self, data: bytes) -> None:
        """Process received bytes: any number of partial or complete lines."""
        if self._closed:
            return
        self._buffer.extend(data)
        while True:
            newline = self._buffer.find(b"\n")
            if newline < 0:
                if len(self._buffer) >= MAX_LINE_BYTES:
                    self._fail("too long")
                return
            if newline + 1 > MAX_LINE_BYTES:
                self._fail("too long")
                return
            line = bytes(self._buffer[:newline])
            del self._buffer[: newline + 1]
            if line == _STATE_REQUEST:
                if not self._reply_state():
                    return
                continue
            try:
                is_down, item = _parse_line(line)
            except _ProtocolError as exc:
                self._fail(str(exc))
                return
            if not self._apply(is_down, item):
                return

    def _apply(self, is_down: bool, item: Item) -> bool:
        """Apply one event: mirror first, then memory, then ack. Returns False if closed."""
        new = dict(self._held)
        if is_down:
            new.setdefault(item, self._clock())  # a repeated DOWN keeps the first time
        else:
            new.pop(item, None)  # UP for an item not held is harmless
        if new.keys() != self._held.keys():
            try:
                write_mirror(self._mirror_path, frozenset(new))
            except OSError:
                # Not recorded, so the worker must not press: nothing changed in memory.
                return self._reply(b"ERR mirror\n")
            self._held = new
        return self._reply(b"OK\n")

    def _reply_state(self) -> bool:
        state = self._state()
        return self._reply(f"STATE {int(state.stopped)} {int(state.user_active)}\n".encode("ascii"))

    def _reply(self, message: bytes) -> bool:
        try:
            self._conn.sendall(message)
        except OSError:
            self._finish()
            return False
        return True

    def _fail(self, reason: str) -> None:
        with contextlib.suppress(OSError):
            self._conn.sendall(f"ERR {reason}\n".encode("ascii"))
        self._finish()

    def _finish(self) -> None:
        """End the session: stop reading, release everything."""
        self._closed = True
        self._buffer.clear()
        try:
            self.release_all()
        finally:
            with contextlib.suppress(OSError):
                self._conn.close()


# ---------------------------------------------------------------------------
# Worker side
# ---------------------------------------------------------------------------


class JournalClient:
    """Worker end: announce an event and block for the guardian's ack.

    Any failure (timeout, ``ERR``, broken socket, garbage) raises ``JournalError`` and the
    client becomes unusable: a late ack could otherwise be mistaken for the next one. On
    failure for a DOWN the caller must NOT press the key.
    """

    def __init__(
        self,
        conn: Connection,
        ack_timeout_ms: float = DEFAULT_ACK_TIMEOUT_MS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._conn = conn
        self._timeout_s = ack_timeout_ms / 1000.0
        self._clock = clock
        self._broken = False

    def down_key(self, keycode: int) -> None:
        """Journal that ``keycode`` is about to go down."""
        self._send("DOWN", "key", keycode)

    def up_key(self, keycode: int) -> None:
        """Journal that ``keycode`` has been released."""
        self._send("UP", "key", keycode)

    def down_button(self, button: int) -> None:
        """Journal that mouse ``button`` is about to go down."""
        self._send("DOWN", "button", button)

    def up_button(self, button: int) -> None:
        """Journal that mouse ``button`` has been released."""
        self._send("UP", "button", button)

    def state(self) -> GuardianState:
        """Ask the guardian for its state (emergency stop, user activity).

        Raises ``JournalError`` on any failure, like the key messages; the caller must then
        treat the session as stopped.
        """
        reply = self._exchange(b"STATE\n")
        match = _STATE_REPLY_RE.fullmatch(reply)
        if match is None:
            raise JournalError("unexpected reply from the guardian")
        self._broken = False
        return GuardianState(stopped=match[1] == b"1", user_active=match[2] == b"1")

    @contextlib.contextmanager
    def held(self, kind: Kind, code: int) -> Iterator[None]:
        """Journal DOWN, yield (the caller presses and releases), always journal UP.

        If journaling the DOWN fails this raises before yielding, so nothing is pressed.
        """
        self._send("DOWN", kind, code)
        try:
            yield
        finally:
            self._send("UP", kind, code)

    def _send(self, verb: str, kind: Kind, code: int) -> None:
        if self._broken:
            raise JournalError("journal connection is broken")
        if not valid_code(kind, code):
            raise JournalError(f"{kind} code out of range: {code}")
        reply = self._exchange(f"{verb} {kind} {code}\n".encode("ascii"))
        if reply.startswith(b"ERR"):
            self._broken = False  # a well-formed refusal leaves the stream in sync
            raise JournalError(f"guardian refused the event: {reply.decode('ascii', 'replace')}")
        if reply != b"OK":
            raise JournalError("unexpected reply from the guardian")
        self._broken = False

    def _exchange(self, message: bytes) -> bytes:
        """Send one request and return the reply line. Leaves ``_broken`` set on success."""
        if self._broken:
            raise JournalError("journal connection is broken")
        self._broken = True  # stays set unless the caller sees a well-formed reply
        deadline = self._clock() + self._timeout_s
        try:
            self._conn.settimeout(self._timeout_s)
            self._conn.sendall(message)
            reply = self._read_line(deadline)
        except TimeoutError:
            raise JournalError("timed out waiting for the guardian") from None
        except OSError as exc:
            raise JournalError(f"journal socket failed: {exc.__class__.__name__}") from None
        return reply

    def _read_line(self, deadline: float) -> bytes:
        buffer = bytearray()
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise TimeoutError
            self._conn.settimeout(remaining)
            chunk = self._conn.recv(_RECV_CHUNK)
            if not chunk:
                raise JournalError("guardian closed the journal connection")
            buffer.extend(chunk)
            newline = buffer.find(b"\n")
            if newline >= 0:
                if newline + 1 != len(buffer):
                    raise JournalError("unexpected data after the ack")
                return bytes(buffer[:newline])
            if len(buffer) >= MAX_LINE_BYTES:
                raise JournalError("ack line too long")
